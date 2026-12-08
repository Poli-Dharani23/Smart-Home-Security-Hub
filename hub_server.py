import time
import json
import uuid
import argparse
from collections import deque
from flask import Flask, request, jsonify
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto_suite import (
    DOMAIN_SCOPE,
    derive_domain_key,
    verify_ecc_signature,
    generate_self_signed_tls_cert,
    IBEEngine,
    CPABEEngine,
    PREEngine,
    HoneyVault,
    SSEEngine,
    FunctionalMotionCounter,
    LightweightHE,
    issue_guest_jwt,
    verify_guest_jwt,
    ratchet_handover_ticket,
)

app = Flask(__name__)

# Single-domain keys
SHARED_CAMERA_AES_KEY = derive_domain_key("camera-aes-gcm")
JWT_SIGNING_KEY = derive_domain_key("guest-oauth-jwt")
HANDOVER_SECRET = derive_domain_key("phone-ticket-handover")
SSE_KEY = derive_domain_key("sse-inverted-index")
IBE_MASTER_SECRET = derive_domain_key("ibe-master-secret")

aesgcm_hub = AESGCM(SHARED_CAMERA_AES_KEY)
ibe_engine = IBEEngine(IBE_MASTER_SECRET)
sse_engine = SSEEngine(SSE_KEY)

REGISTERED_CAMERAS: dict[str, str] = {}
SEALED_EVENTS: dict[str, dict] = {}
HE_HOURLY_CIPHERS: list[int] = []
HE_TOTAL_NOISE_R: int = 0
ZONE_COUNTS: list[int] = [0, 0, 0]  # [driveway, front-porch, backyard]

# Sliding-Window Rate Limiter & Quarantine
RATE_WINDOW_SEC = 5.0
MAX_REQUESTS_PER_WINDOW = 4
CAMERA_REQUEST_TIMESTAMPS: dict[str, deque] = {}
QUARANTINED_CAMERAS: dict[str, dict] = {}

PHONE_SESSION = {
    "current_cell": "Home-WiFi-6GHz",
    "ticket_id": "TICKET-RESUME-INITIAL0",
    "epoch": 1,
}


@app.route("/register_camera", methods=["POST"])
def register_camera():
    data = request.get_json(force=True)
    cam_id = data["camera_id"]
    REGISTERED_CAMERAS[cam_id] = data["ecc_public_key_pem"]
    return jsonify({"status": "registered", "camera_id": cam_id, "aes_key_hex": SHARED_CAMERA_AES_KEY.hex()})


@app.route("/ingest", methods=["POST"])
def ingest_event():
    global HE_TOTAL_NOISE_R
    data = request.get_json(force=True)
    cam_id = data.get("camera_id", "unknown")

    # 1. Availability Guard: Quarantine check
    if cam_id in QUARANTINED_CAMERAS:
        return jsonify({"error": "QUARANTINED", "reason": QUARANTINED_CAMERAS[cam_id]["reason"]}), 403

    # 2. Sliding-Window Rate Limiter
    now = time.time()
    q = CAMERA_REQUEST_TIMESTAMPS.setdefault(cam_id, deque())
    while q and now - q[0] > RATE_WINDOW_SEC:
        q.popleft()
    q.append(now)

    if len(q) > MAX_REQUESTS_PER_WINDOW:
        QUARANTINED_CAMERAS[cam_id] = {
            "quarantined_at": now,
            "reason": f"Rate limit exceeded ({len(q)} reqs in {RATE_WINDOW_SEC}s)",
        }
        return jsonify({"error": "RATE_LIMIT_QUARANTINE_ENGAGED", "camera_id": cam_id}), 429

    # 3. Integrity Guard: ECC Signature check
    pub_pem = REGISTERED_CAMERAS.get(cam_id)
    if not pub_pem or not verify_ecc_signature(
        pub_pem, data["iv_hex"], data["ciphertext_hex"], data["ecc_signature_hex"]
    ):
        return jsonify({"error": "ECC_SIGNATURE_INVALID", "action": "DROPPED"}), 400

    # 4. Confidentiality Decryption (AES-256-GCM inside TLS channel)
    try:
        iv = bytes.fromhex(data["iv_hex"])
        ct = bytes.fromhex(data["ciphertext_hex"])
        event_obj = json.loads(aesgcm_hub.decrypt(iv, ct, DOMAIN_SCOPE).decode("utf-8"))
    except Exception:
        return jsonify({"error": "AES_GCM_TAG_FAILED", "action": "DROPPED"}), 400

    assert event_obj.get("gps") is None, "Privacy violation: GPS must be omitted!"

    event_id = f"EVT-{uuid.uuid4().hex[:8].upper()}"
    abe_ct = CPABEEngine.encrypt(json.dumps(event_obj), "FamilyMember OR TrustedNeighbour")
    ibe_alert = ibe_engine.encrypt(
        f"ALERT [{event_obj['zone']}]: {event_obj['event_type']} ({event_obj['temp_camera_id']})",
        recipient_identity="owner-phone",
    )

    keywords = [event_obj["zone"].replace("-", ""), event_obj["event_type"], "motion"]
    sse_engine.index_event(event_id, keywords)

    c_he, r_he = LightweightHE.encrypt(1)
    HE_HOURLY_CIPHERS.append(c_he)
    HE_TOTAL_NOISE_R += r_he

    zone_map = {"driveway": 0, "front-porch": 1, "backyard": 2}
    ZONE_COUNTS[zone_map.get(event_obj["zone"], 0)] += 1

    SEALED_EVENTS[event_id] = {
        "event_id": event_id,
        "temp_camera_id": event_obj["temp_camera_id"],
        "abe_ciphertext": abe_ct,
        "ibe_alert": ibe_alert,
        "raw_clip_text": event_obj["description"],
    }

    return jsonify({"status": "sealed", "event_id": event_id, "ibe_alert": ibe_alert}), 201


@app.route("/owner/ibe_key/<identity>", methods=["GET"])
def extract_ibe_key(identity: str):
    return jsonify({"identity": identity, "ibe_private_key_hex": ibe_engine.extract_private_key(identity).hex()})


@app.route("/search", methods=["POST"])
def sse_search():
    trapdoor = request.get_json(force=True)["trapdoor"]
    return jsonify({"trapdoor": trapdoor, "matched_event_ids": sse_engine.search(trapdoor)})


@app.route("/share/pre", methods=["POST"])
def pre_share_clip():
    data = request.get_json(force=True)
    event_id = data["event_id"]
    owner_pk = int(data["owner_pk"])
    rekey_pkg = data["rekey_pkg"]

    if event_id not in SEALED_EVENTS:
        return jsonify({"error": "Not found"}), 404

    clip_payload = f"{event_id}: {SEALED_EVENTS[event_id]['raw_clip_text']}"
    cipher_owner = PREEngine.encrypt_for_owner(clip_payload, owner_pk)
    re_encrypted = PREEngine.hub_reencrypt(cipher_owner, rekey_pkg)

    if re_encrypted is None:
        return jsonify({"error": "PRE_REKEY_EXPIRED"}), 403

    return jsonify({"event_id": event_id, "re_encrypted_for_neighbour": re_encrypted})


@app.route("/stats/daily", methods=["GET"])
def daily_stats():
    fe_vec = FunctionalMotionCounter.encrypt_zone_vector(ZONE_COUNTS)
    motion_count_only = FunctionalMotionCounter.evaluate_total_motion_count(fe_vec)

    he_sum_c = 0
    for c in HE_HOURLY_CIPHERS:
        he_sum_c = LightweightHE.add_ciphertexts(he_sum_c, c)
    he_decrypted_total = LightweightHE.decrypt(he_sum_c, HE_TOTAL_NOISE_R)

    return jsonify({
        "fe_motion_count_only": motion_count_only,
        "he_ciphertext_sum": he_sum_c,
        "he_decrypted_daily_total": he_decrypted_total,
    })


@app.route("/vault/unlock", methods=["POST"])
def unlock_honey_vault():
    password = request.get_json(force=True).get("password", "")
    return jsonify({"vault": HoneyVault.unlock(password)})


@app.route("/auth/guest_jwt", methods=["POST"])
def create_guest_jwt():
    guest_name = request.get_json(force=True).get("guest_name", "Visitor")
    return jsonify({"jwt": issue_guest_jwt(guest_name, JWT_SIGNING_KEY)})


@app.route("/guest/clips", methods=["GET"])
def guest_view_clips():
    token = request.headers.get("Authorization", "").replace("Bearer ", "").strip()
    valid, payload = verify_guest_jwt(token, JWT_SIGNING_KEY)
    if not valid:
        return jsonify({"error": "INVALID_OR_EXPIRED_JWT"}), 401
    return jsonify({
        "guest": payload["sub"],
        "scopes": payload["scopes"],
        "motion_count_only": sum(ZONE_COUNTS),
    })


@app.route("/session/handover", methods=["POST"])
def phone_handover():
    target_cell = request.get_json(force=True).get("target_cell", "5G-Macro-Cell-42")
    PHONE_SESSION["epoch"] += 1
    res = ratchet_handover_ticket(
        PHONE_SESSION["ticket_id"],
        target_cell,
        PHONE_SESSION["epoch"],
        HANDOVER_SECRET,
    )
    PHONE_SESSION["current_cell"] = target_cell
    PHONE_SESSION["ticket_id"] = res["ticket_id"]
    return jsonify(res)


@app.route("/admin/quarantine", methods=["GET", "POST"])
def manage_quarantine():
    if request.method == "POST":
        cam_id = request.get_json(force=True).get("release_camera_id")
        QUARANTINED_CAMERAS.pop(cam_id, None)
        CAMERA_REQUEST_TIMESTAMPS.pop(cam_id, None)
        return jsonify({"released": cam_id})
    return jsonify({"quarantined_cameras": QUARANTINED_CAMERAS})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Smart-Home Security Hub (Flask Server)")
    parser.add_argument("--no-tls", action="store_true", help="Disable HTTPS TLS")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()

    if args.no_tls:
        app.run(host="127.0.0.1", port=args.port)
    else:
        cert_file, key_file = generate_self_signed_tls_cert()
        print("[Hub] Starting Flask Server with TLS enabled on https://127.0.0.1:5000")
        app.run(host="127.0.0.1", port=args.port, ssl_context=(cert_file, key_file))