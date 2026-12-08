import requests
import urllib3
from crypto_suite import (
    CameraCryptoModule,
    PREEngine,
    CPABEEngine,
    IBEEngine,
    SSEEngine,
    derive_domain_key,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
HUB_URL = "https://127.0.0.1:5000"


def register_cam(cam_id: str) -> CameraCryptoModule:
    temp_cam = CameraCryptoModule(cam_id, b"\x00" * 32)
    r = requests.post(
        f"{HUB_URL}/register_camera",
        json={"camera_id": cam_id, "ecc_public_key_pem": temp_cam.get_public_key_pem()},
        verify=False,
    ).json()
    cam = CameraCryptoModule(cam_id, bytes.fromhex(r["aes_key_hex"]))
    requests.post(
        f"{HUB_URL}/register_camera",
        json={"camera_id": cam_id, "ecc_public_key_pem": cam.get_public_key_pem()},
        verify=False,
    )
    return cam


def run_full_simulation():
    print("\n=== 1. REGISTERING CAMERAS (LIMITED TO AES + ECC) ===")
    cam1 = register_cam("CAM-01")
    cam2 = register_cam("CAM-02")
    print("Registered CAM-01 and CAM-02 over TLS.")

    print("\n=== 2. CAMERA RECORDS MOTION EVENT (FACE-BLUR, NO GPS, TEMP ID) ===")
    sealed_pkt = cam1.seal_motion_event("front-porch", "courier", "Parcel delivered at porch", face_blur=True)
    resp = requests.post(f"{HUB_URL}/ingest", json=sealed_pkt, verify=False).json()
    event_id = resp["event_id"]
    print(f"Hub Sealed Event: {event_id} | Temp Camera ID: {sealed_pkt['temp_camera_id']}")

    print("\n=== 3. OWNER PHONE DECRYPTS IBE ALERT ('owner-phone') ===")
    key_resp = requests.get(f"{HUB_URL}/owner/ibe_key/owner-phone", verify=False).json()
    phone_ibe_key = bytes.fromhex(key_resp["ibe_private_key_hex"])
    print("Decrypted IBE Alert:", IBEEngine.decrypt(resp["ibe_alert"], phone_ibe_key))

    print("\n=== 4. MITM INTEGRITY TEST (TAMPERED ECC SIGNATURE) ===")
    tampered = dict(sealed_pkt)
    tampered["ecc_signature_hex"] = ("00" if tampered["ecc_signature_hex"][:2] != "00" else "ff") + tampered["ecc_signature_hex"][2:]
    tamper_resp = requests.post(f"{HUB_URL}/ingest", json=tampered, verify=False)
    print(f"Tampered Packet ({tamper_resp.status_code}): {tamper_resp.json()}")

    print("\n=== 5. SSE KEYWORD SEARCH ON ENCRYPTED EVENTS ===")
    sse_client = SSEEngine(derive_domain_key("sse-inverted-index"))
    trapdoor = sse_client.generate_trapdoor("courier")
    sse_res = requests.post(f"{HUB_URL}/search", json={"trapdoor": trapdoor}, verify=False).json()
    print(f"SSE Search 'courier' -> Matched IDs: {sse_res['matched_event_ids']}")

    print("\n=== 6. PROXY RE-ENCRYPTION (PRE) FOR NEIGHBOUR PROCESS ===")
    owner_keys = PREEngine.generate_keys()
    neighbour_keys = PREEngine.generate_keys()
    rekey_pkg = PREEngine.generate_rekey(owner_keys["sk"], neighbour_keys["sk"], ttl_seconds=900)

    pre_resp = requests.post(
        f"{HUB_URL}/share/pre",
        json={"event_id": event_id, "owner_pk": str(owner_keys["pk"]), "rekey_pkg": rekey_pkg},
        verify=False,
    ).json()
    neighbour_plaintext = PREEngine.neighbour_decrypt(
        pre_resp["re_encrypted_for_neighbour"], neighbour_keys["sk"]
    )
    print(f"Neighbour decrypted re-encrypted clip: {neighbour_plaintext}")

    print("\n=== 7. CP-ABE POLICY ('FamilyMember OR TrustedNeighbour') ===")
    abe_ct = CPABEEngine.encrypt("CONFIDENTIAL_CLIP_METADATA")
    print("Guest attempt:", CPABEEngine.decrypt(abe_ct, ["Guest"]))
    print("TrustedNeighbour attempt:", CPABEEngine.decrypt(abe_ct, ["TrustedNeighbour"]))

    print("\n=== 8. HONEY ENCRYPTION PASSWORD VAULT ===")
    wrong_vault = requests.post(f"{HUB_URL}/vault/unlock", json={"password": "admin123"}, verify=False).json()
    real_vault = requests.post(f"{HUB_URL}/vault/unlock", json={"password": "HomeOwner#2026"}, verify=False).json()
    print(f"Wrong Password ('admin123') -> Decoy: {wrong_vault['vault']}")
    print(f"Real Password ('HomeOwner#2026') -> Authentic: {real_vault['vault']}")

    print("\n=== 9. FUNCTIONAL ENCRYPTION (MOTION-COUNT ONLY) & HE DAILY STATS ===")
    stats = requests.get(f"{HUB_URL}/stats/daily", verify=False).json()
    print(f"Daily Stats: {stats}")

    print("\n=== 10. OAUTH-STYLE JWT FOR GUEST & PHONE TICKET HANDOVER ===")
    jwt_token = requests.post(f"{HUB_URL}/auth/guest_jwt", json={"guest_name": "Alice"}, verify=False).json()["jwt"]
    guest_view = requests.get(
        f"{HUB_URL}/guest/clips", headers={"Authorization": f"Bearer {jwt_token}"}, verify=False
    ).json()
    print(f"Guest JWT View: {guest_view}")

    handover = requests.post(
        f"{HUB_URL}/session/handover", json={"target_cell": "5G-Macro-Cell-42"}, verify=False
    ).json()
    print(f"Phone Handover: {handover}")

    print("\n=== 11. RATE-LIMITING QUARANTINE ON FLOODING CAMERA ===")
    for i in range(7):
        pkt = cam2.seal_motion_event("driveway", "intrusion", f"Flood burst #{i+1}")
        r = requests.post(f"{HUB_URL}/ingest", json=pkt, verify=False)
        print(f"CAM-02 Burst #{i+1} -> HTTP {r.status_code}: {r.json().get('error', r.json().get('status'))}")

    ok_pkt = cam1.seal_motion_event("backyard", "pet", "Dog walked past patio")
    ok_r = requests.post(f"{HUB_URL}/ingest", json=ok_pkt, verify=False)
    print(f"CAM-01 Availability Check -> HTTP {ok_r.status_code}: {ok_r.json()['status']}")


if __name__ == "__main__":
    run_full_simulation()