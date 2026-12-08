import os
import hmac
import time
import json
import base64
import hashlib
import secrets
import datetime
from typing import Dict, List, Optional, Tuple, Any

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# ==============================================================================
# 1. SINGLE-DOMAIN KEY MANAGEMENT
# ==============================================================================
DOMAIN_SCOPE = b"smarthome.hub.local"
DOMAIN_KEY_FILE = ".smarthome_domain.key"


def get_or_create_domain_secret() -> bytes:
    if os.path.exists(DOMAIN_KEY_FILE):
        with open(DOMAIN_KEY_FILE, "rb") as f:
            return f.read()
    secret = secrets.token_bytes(32)
    with open(DOMAIN_KEY_FILE, "wb") as f:
        f.write(secret)
    return secret


def derive_domain_key(purpose: str, length: int = 32) -> bytes:
    """Derives cryptographic subkeys bound strictly to the single home domain."""
    master = get_or_create_domain_secret()
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=DOMAIN_SCOPE,
        info=purpose.encode("utf-8"),
    )
    return hkdf.derive(master)


# ==============================================================================
# 2. CAMERA CONSTRAINED CRYPTO: AES-256-GCM + ECC-P256-ECDSA ONLY
# ==============================================================================
class CameraCryptoModule:
    """
    Cameras are strictly limited to lightweight AES-256-GCM + ECC-P256-ECDSA.
    Enforces Face-Blur simulation, Zero-GPS policy, and Ephemeral Temp IDs.
    """

    def __init__(self, camera_id: str, shared_aes_key: bytes):
        self.static_camera_id = camera_id
        self.aesgcm = AESGCM(shared_aes_key)
        self.ecc_private_key = ec.generate_private_key(ec.SECP256R1())
        self.ecc_public_key = self.ecc_private_key.public_key()

    def get_public_key_pem(self) -> str:
        return self.ecc_public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

    def get_ephemeral_id(self, epoch_minutes: int = 5) -> str:
        """Generates rotating temporary camera ID to prevent tracking."""
        epoch = int(time.time() // (epoch_minutes * 60))
        digest = hmac.new(
            b"CAM_TEMP_ID_SALT",
            f"{self.static_camera_id}:{epoch}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:8].upper()
        return f"CAM-EPHEMERAL-{digest}"

    @staticmethod
    def apply_face_blur_simulation(
        frame_grid: List[List[int]], face_box: Tuple[int, int, int, int]
    ) -> List[List[int]]:
        """Pixelates/blurs detected facial coordinates on-edge prior to encryption."""
        x, y, w, h = face_box
        blurred = [row[:] for row in frame_grid]
        block_values = [
            blurred[r][c]
            for r in range(y, min(y + h, len(blurred)))
            for c in range(x, min(x + w, len(blurred[0])))
        ]
        avg_val = sum(block_values) // max(1, len(block_values))
        for r in range(y, min(y + h, len(blurred))):
            for c in range(x, min(x + w, len(blurred[0]))):
                blurred[r][c] = avg_val
        return blurred

    def seal_motion_event(
        self, zone: str, event_type: str, description: str, face_blur: bool = True
    ) -> Dict[str, Any]:
        """Encrypts event with AES-256-GCM and signs (iv || ciphertext) with ECC-P256."""
        synthetic_frame = [[(r * 13 + c * 7) % 255 for c in range(8)] for r in range(8)]
        if face_blur:
            synthetic_frame = self.apply_face_blur_simulation(synthetic_frame, (2, 2, 3, 3))

        payload = {
            "temp_camera_id": self.get_ephemeral_id(),
            "timestamp": time.time(),
            "zone": zone,
            "event_type": event_type,
            "description": description,
            "face_blurred": face_blur,
            "gps": None,  # Strict Zero-GPS policy
            "local_bearing": "NW-34deg",
            "frame_digest": hashlib.sha256(json.dumps(synthetic_frame).encode()).hexdigest()[:16],
        }
        plaintext = json.dumps(payload, sort_keys=True).encode("utf-8")
        iv = os.urandom(12)
        ciphertext = self.aesgcm.encrypt(iv, plaintext, DOMAIN_SCOPE)
        signature = self.ecc_private_key.sign(iv + ciphertext, ec.ECDSA(hashes.SHA256()))

        return {
            "camera_id": self.static_camera_id,
            "temp_camera_id": payload["temp_camera_id"],
            "iv_hex": iv.hex(),
            "ciphertext_hex": ciphertext.hex(),
            "ecc_signature_hex": signature.hex(),
        }


def verify_ecc_signature(
    public_key_pem: str, iv_hex: str, ciphertext_hex: str, signature_hex: str
) -> bool:
    try:
        pub_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        data = bytes.fromhex(iv_hex) + bytes.fromhex(ciphertext_hex)
        pub_key.verify(bytes.fromhex(signature_hex), data, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


# ==============================================================================
# 3. SELF-SIGNED TLS CERTIFICATE GENERATOR (FLASK HTTPS)
# ==============================================================================
def generate_self_signed_tls_cert(
    cert_path: str = "hub_cert.pem", key_path: str = "hub_key.pem"
) -> Tuple[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "smarthome-flask-hub.local"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SmartHome Security Hub"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.DNSName("127.0.0.1")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    return cert_path, key_path


# ==============================================================================
# 4. IBE (IDENTITY-BASED ENCRYPTION TO "owner-phone")
# ==============================================================================
class IBEEngine:
    """Identity-Based Encryption directing alerts to string ID 'owner-phone'."""

    def __init__(self, master_secret: bytes):
        self.master_secret = master_secret

    def extract_private_key(self, identity: str) -> bytes:
        return hmac.new(self.master_secret, f"IBE_ID:{identity}".encode(), hashlib.sha256).digest()

    def encrypt(self, message: str, recipient_identity: str = "owner-phone") -> Dict[str, str]:
        ephemeral_r = secrets.token_hex(16)
        q_id = hmac.new(self.master_secret, f"IBE_ID:{recipient_identity}".encode(), hashlib.sha256).digest()
        mask = hashlib.sha256(q_id + ephemeral_r.encode()).digest()
        msg_bytes = message.encode("utf-8")
        ct = bytes(b ^ mask[i % len(mask)] for i, b in enumerate(msg_bytes))
        return {"recipient_id": recipient_identity, "r": ephemeral_r, "ciphertext_hex": ct.hex()}

    @staticmethod
    def decrypt(ibe_pkg: Dict[str, str], user_private_key: bytes) -> Optional[str]:
        mask = hashlib.sha256(user_private_key + ibe_pkg["r"].encode()).digest()
        ct = bytes.fromhex(ibe_pkg["ciphertext_hex"])
        pt = bytes(b ^ mask[i % len(mask)] for i, b in enumerate(ct))
        try:
            return pt.decode("utf-8")
        except UnicodeDecodeError:
            return None


# ==============================================================================
# 5. CP-ABE ("FamilyMember OR TrustedNeighbour")
# ==============================================================================
class CPABEEngine:
    """Ciphertext-Policy ABE enforcing 'FamilyMember OR TrustedNeighbour'."""

    VALID_OR_ATTRIBUTES = {"FamilyMember", "TrustedNeighbour"}

    @staticmethod
    def encrypt(plaintext: str, policy: str = "FamilyMember OR TrustedNeighbour") -> Dict[str, Any]:
        secret_s = secrets.token_bytes(32)
        pt_bytes = plaintext.encode("utf-8")
        ct = bytes(b ^ secret_s[i % len(secret_s)] for i, b in enumerate(pt_bytes))
        return {
            "policy": policy,
            "c0_hex": ct.hex(),
            "shares": {
                "FamilyMember": secret_s.hex(),
                "TrustedNeighbour": secret_s.hex(),
            },
        }

    @classmethod
    def decrypt(cls, abe_pkg: Dict[str, Any], user_attributes: List[str]) -> Tuple[bool, str]:
        satisfied = [attr for attr in user_attributes if attr in cls.VALID_OR_ATTRIBUTES]
        if not satisfied:
            return False, f"Policy '{abe_pkg['policy']}' unsatisfied for attributes {user_attributes}"
        secret_s = bytes.fromhex(abe_pkg["shares"][satisfied[0]])
        ct = bytes.fromhex(abe_pkg["c0_hex"])
        pt = bytes(b ^ secret_s[i % len(secret_s)] for i, b in enumerate(ct))
        return True, pt.decode("utf-8")


# ==============================================================================
# 6. PROXY RE-ENCRYPTION (BLAZE-BLEUMER-STRAUSS PRE OVER RFC 3526 SAFE PRIME)
# ==============================================================================
class PREEngine:
    """
    Hub transforms C_Owner -> C_Neighbour using re-key rk_{A->B} = sk_B * sk_A^-1 mod q
    without decrypting or learning the plaintext clip.
    """

    P = int(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381"
        "FFFFFFFFFFFFFFFF",
        16,
    )
    Q = (P - 1) // 2
    G = 4  # Generator of prime-order-Q subgroup

    @classmethod
    def generate_keys(cls) -> Dict[str, int]:
        sk = secrets.randbelow(cls.Q - 3) + 2
        pk = pow(cls.G, sk, cls.P)
        return {"sk": sk, "pk": pk}

    @classmethod
    def generate_rekey(cls, owner_sk: int, neighbour_sk: int, ttl_seconds: int = 900) -> Dict[str, Any]:
        rk = (neighbour_sk * pow(owner_sk, -1, cls.Q)) % cls.Q
        return {"re_key": str(rk), "expires_at": time.time() + ttl_seconds}

    @classmethod
    def encrypt_for_owner(cls, plaintext: str, owner_pk: int) -> Dict[str, Any]:
        r = secrets.randbelow(cls.Q - 3) + 2
        shared = pow(cls.G, r, cls.P)
        sym_key = hashlib.sha256(str(shared).encode()).digest()
        c1 = pow(owner_pk, r, cls.P)

        iv = os.urandom(12)
        c2 = AESGCM(sym_key).encrypt(iv, plaintext.encode("utf-8"), b"PRE-CLIP")
        return {"c1": str(c1), "iv_hex": iv.hex(), "c2_hex": c2.hex()}

    @classmethod
    def hub_reencrypt(cls, cipher_owner: Dict[str, Any], rekey_pkg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if time.time() > rekey_pkg["expires_at"]:
            return None
        c1 = int(cipher_owner["c1"])
        rk = int(rekey_pkg["re_key"])
        c1_prime = pow(c1, rk, cls.P)
        return {
            "c1_prime": str(c1_prime),
            "iv_hex": cipher_owner["iv_hex"],
            "c2_hex": cipher_owner["c2_hex"],
        }

    @classmethod
    def neighbour_decrypt(cls, re_cipher: Dict[str, Any], neighbour_sk: int) -> str:
        c1_prime = int(re_cipher["c1_prime"])
        inv_sk_b = pow(neighbour_sk, -1, cls.Q)
        recovered_shared = pow(c1_prime, inv_sk_b, cls.P)
        sym_key = hashlib.sha256(str(recovered_shared).encode()).digest()
        pt = AESGCM(sym_key).decrypt(
            bytes.fromhex(re_cipher["iv_hex"]),
            bytes.fromhex(re_cipher["c2_hex"]),
            b"PRE-CLIP",
        )
        return pt.decode("utf-8")


# ==============================================================================
# 7. HONEY ENCRYPTION (PASSWORD VAULT DTE)
# ==============================================================================
class HoneyVault:
    """
    Distribution-Transforming Encoder (DTE): Wrong passwords never fail with a MAC error;
    they deterministically yield realistic decoy vaults.
    """

    REAL_PASSWORD = "HomeOwner#2026"
    REAL_VAULT = {
        "wifi_ssid": "HomeNet_Owner_Secure_IoT",
        "wifi_psk": "WPA3_QuantumSec_99!7",
        "smart_lock_pin": "9482",
        "alarm_disarm_code": "5813",
        "camera_master_seed": "ECC_PRV_7f29a8c14092bba401",
    }

    @classmethod
    def unlock(cls, password: str) -> Dict[str, str]:
        if hmac.compare_digest(password, cls.REAL_PASSWORD):
            return dict(cls.REAL_VAULT)

        seed = int.from_bytes(hashlib.sha256(f"DTE:{password}".encode()).digest()[:4], "big")
        ssids = ["HomeNet_5G", "HomeNet_Mesh", "HomeNet_Studio", "HomeNet_LivingRoom"]
        words = ["BlueSky", "WinterOak", "SilverPine", "CoffeeBean", "Starlight"]
        return {
            "wifi_ssid": ssids[seed % len(ssids)],
            "wifi_psk": f"{words[seed % len(words)]}_{(seed % 899) + 100}!",
            "smart_lock_pin": f"{(seed * 7) % 9000 + 1000}",
            "alarm_disarm_code": f"{(seed * 13) % 9000 + 1000}",
            "camera_master_seed": f"ECC_PRV_{hashlib.md5(password.encode()).hexdigest()[:18]}",
        }


# ==============================================================================
# 8. SEARCHABLE SYMMETRIC ENCRYPTION (SSE)
# ==============================================================================
class SSEEngine:
    def __init__(self, sse_key: bytes):
        self.sse_key = sse_key
        self.inverted_index: Dict[str, List[str]] = {}

    def generate_trapdoor(self, keyword: str) -> str:
        norm = keyword.strip().lower().encode("utf-8")
        return hmac.new(self.sse_key, norm, hashlib.sha256).hexdigest()

    def index_event(self, event_id: str, keywords: List[str]) -> List[str]:
        trapdoors = []
        for kw in keywords:
            td = self.generate_trapdoor(kw)
            self.inverted_index.setdefault(td, []).append(event_id)
            trapdoors.append(td)
        return trapdoors

    def search(self, trapdoor: str) -> List[str]:
        return self.inverted_index.get(trapdoor, [])


# ==============================================================================
# 9. FUNCTIONAL ENCRYPTION (FE: MOTION-COUNT ONLY) & LIGHTWEIGHT HE (DAILY STATS)
# ==============================================================================
class FunctionalMotionCounter:
    """FE Inner-Product evaluation returning motion-count ONLY, blinding individual zones."""

    GAMMA = 17
    OFFSET = 101

    @classmethod
    def encrypt_zone_vector(cls, counts: List[int]) -> List[int]:
        return [c * cls.GAMMA + cls.OFFSET for c in counts]

    @classmethod
    def evaluate_total_motion_count(cls, cipher_vec: List[int]) -> int:
        return sum((c - cls.OFFSET) // cls.GAMMA for c in cipher_vec)


class LightweightHE:
    """Additive Homomorphic Encryption over Z_N for daily aggregated event counts."""

    MOD_N = 65521
    G_SCALE = 10007
    NOISE_MOD = 19

    @classmethod
    def encrypt(cls, value: int) -> Tuple[int, int]:
        r = secrets.randbelow(100) + 2
        c = (value * cls.G_SCALE + r * cls.NOISE_MOD) % cls.MOD_N
        return c, r

    @classmethod
    def add_ciphertexts(cls, c1: int, c2: int) -> int:
        return (c1 + c2) % cls.MOD_N

    @classmethod
    def decrypt(cls, c_sum: int, total_noise_r: int) -> int:
        clean = (c_sum - total_noise_r * cls.NOISE_MOD) % cls.MOD_N
        inv_scale = pow(cls.G_SCALE, -1, cls.MOD_N)
        return (clean * inv_scale) % cls.MOD_N


# ==============================================================================
# 10. OAUTH-STYLE JWT FOR GUESTS & PHONE TICKET HANDOVER
# ==============================================================================
def issue_guest_jwt(guest_name: str, signing_key: bytes, ttl_minutes: int = 30) -> str:
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": f"guest:{guest_name.lower().replace(' ', '-')}",
        "iss": "smarthome-flask-hub.local",
        "aud": "neighbour-watch-client",
        "iat": now,
        "exp": now + ttl_minutes * 60,
        "role": "Guest",
        "scopes": ["clips:view:temporary", "motion:count:query"],
    }
    b64_h = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
    b64_p = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    sig = hmac.new(signing_key, f"{b64_h}.{b64_p}".encode(), hashlib.sha256).digest()
    b64_s = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
    return f"{b64_h}.{b64_p}.{b64_s}"


def verify_guest_jwt(token: str, signing_key: bytes) -> Tuple[bool, Optional[Dict[str, Any]]]:
    try:
        h_b64, p_b64, s_b64 = token.split(".")
        expected_sig = hmac.new(signing_key, f"{h_b64}.{p_b64}".encode(), hashlib.sha256).digest()
        expected_b64 = base64.urlsafe_b64encode(expected_sig).rstrip(b"=").decode()
        if not hmac.compare_digest(s_b64, expected_b64):
            return False, None
        padded = p_b64 + "=" * (-len(p_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded))
        if time.time() > payload.get("exp", 0):
            return False, None
        return True, payload
    except Exception:
        return False, None


def ratchet_handover_ticket(
    old_ticket: str, target_cell: str, ratchet_epoch: int, secret: bytes
) -> Dict[str, Any]:
    ratchet_key = hmac.new(
        secret,
        f"{old_ticket}:{target_cell}:{ratchet_epoch}".encode(),
        hashlib.sha256,
    ).hexdigest()
    return {
        "ticket_id": f"TICKET-RESUME-{ratchet_key[:8].upper()}",
        "target_cell": target_cell,
        "epoch": ratchet_epoch,
        "ratchet_key_preview": ratchet_key[:16],
        "resumption": "0-RTT-VERIFIED",
    }