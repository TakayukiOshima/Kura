"""UEFI Secure Boot（FR-01）のホスト側の道具：鍵（PK・KEK・db）の生成、PE の Authenticode 署名、OVMF の変数ストアへの鍵の登録。
外部の道具（sbsign・efitools・virt-fw-vars）を使わず、Python の cryptography だけで行う（CI の依存を増やさない）"""
import datetime, hashlib, os, struct, uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

# ---------------- DER ----------------


def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, body):
    return bytes([tag]) + _len(len(body)) + body


def seq(*xs):
    return tlv(0x30, b"".join(xs))


def set_of(*xs):
    # DER の SET OF は要素のエンコードの順に並べる
    return tlv(0x31, b"".join(sorted(xs)))


def oid(s):
    p = [int(x) for x in s.split(".")]
    out = bytes([40 * p[0] + p[1]])
    for v in p[2:]:
        enc = [v & 0x7F]
        v >>= 7
        while v:
            enc.append(0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(reversed(enc))
    return tlv(0x06, out)


def integer(v):
    b = v.to_bytes((v.bit_length() + 8) // 8, "big")
    return tlv(0x02, b)


def octets(b):
    return tlv(0x04, b)


NULL = b"\x05\x00"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_RSA = "1.2.840.113549.1.1.1"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SPC_INDIRECT = "1.3.6.1.4.1.311.2.1.4"
OID_SPC_PE_IMAGE = "1.3.6.1.4.1.311.2.1.15"
OID_SPC_OPUS = "1.3.6.1.4.1.311.2.1.12"


def _header_len(der):
    """DER の TLV の、タグと長さの部分の長さ"""
    return 2 if der[1] < 0x80 else 2 + (der[1] & 0x7F)


# ---------------- 鍵 ----------------

ROLES = ["PK", "KEK", "db"]


def keys(d):
    """d に PK・KEK・db の鍵（RSA 2048）と自己署名の証明書を作る（なければ）。{"PK": (秘密鍵, 証明書), ...}"""
    os.makedirs(d, exist_ok=True)
    out = {}
    for role in ROLES:
        kp, cp = os.path.join(d, role + ".key"), os.path.join(d, role + ".crt")
        if not os.path.exists(kp) or not os.path.exists(cp):
            k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Kura Secure Boot %s (development)" % role)])
            now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
            c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
                 .serial_number(x509.random_serial_number()).not_valid_before(now)
                 .not_valid_after(now + datetime.timedelta(days=365 * 30))
                 .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                 .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
                 .sign(k, hashes.SHA256()))
            with open(kp, "wb") as f:
                f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            os.chmod(kp, 0o600)
            with open(cp, "wb") as f:
                f.write(c.public_bytes(serialization.Encoding.PEM))
        k = serialization.load_pem_private_key(open(kp, "rb").read(), None)
        c = x509.load_pem_x509_certificate(open(cp, "rb").read())
        out[role] = (k, c)
    return out


# ---------------- PE の Authenticode 署名 ----------------


def _pe_layout(pe):
    off = struct.unpack_from("<I", pe, 0x3C)[0]
    assert pe[off:off + 4] == b"PE\0\0", "not a PE image"
    opt = off + 24
    magic = struct.unpack_from("<H", pe, opt)[0]
    assert magic == 0x20B, "PE32+ only"
    # PE32+：DataDirectory は オプションヘッダの 112 バイト目から。4 番が証明書の表（ファイル上の位置と大きさ）
    return opt + 112 + 4 * 8


def strip(pe):
    """署名（証明書の表）を外した PE"""
    sec = _pe_layout(pe)
    ptr, size = struct.unpack_from("<II", pe, sec)
    if size == 0:
        return pe
    b = bytearray(pe[:ptr])
    struct.pack_into("<II", b, sec, 0, 0)
    return bytes(b)


def sign(pe, key, cert, authenticode):
    """PE に Authenticode の署名（PKCS#7 SignedData、SHA-256・RSA）を付ける。authenticode は PE のハッシュを計算する関数。
    同じ鍵・同じ入力なら同じ結果（RSA PKCS#1 v1.5 は決定的。LR-11 の再現可能ビルド）"""
    pe = strip(pe)
    # 証明書の表は 8 バイト境界に置く（境界までの詰め物もハッシュに含まれる）
    pe = pe + b"\0" * (-len(pe) % 8)
    digest = authenticode(pe)
    spc = seq(seq(oid(OID_SPC_PE_IMAGE), seq(b"\x03\x01\x00", b"\xa0\x04\xa2\x02\x80\x00")),
              seq(seq(oid(OID_SHA256), NULL), octets(digest)))
    # messageDigest は SpcIndirectDataContent の中身（外側の SEQUENCE のタグと長さを除く）のハッシュ
    md = hashlib.sha256(spc[_header_len(spc):]).digest()
    attrs = [seq(oid(OID_CONTENT_TYPE), set_of(oid(OID_SPC_INDIRECT))),
             seq(oid(OID_SPC_OPUS), set_of(seq())),
             seq(oid(OID_MESSAGE_DIGEST), set_of(octets(md)))]
    signed_attrs = set_of(*attrs)
    sig = key.sign(signed_attrs, padding.PKCS1v15(), hashes.SHA256())
    cder = cert.public_bytes(serialization.Encoding.DER)
    issuer = cert.issuer.public_bytes()
    signer = seq(integer(1), seq(issuer, integer(cert.serial_number)), seq(oid(OID_SHA256), NULL),
                 b"\xa0" + signed_attrs[1:],  # [0] IMPLICIT（SET のタグを置き換える）
                 seq(oid(OID_RSA), NULL), octets(sig))
    sd = seq(integer(1), set_of(seq(oid(OID_SHA256), NULL)),
             seq(oid(OID_SPC_INDIRECT), tlv(0xA0, spc)),
             tlv(0xA0, cder),
             set_of(signer))
    p7 = seq(oid(OID_SIGNED_DATA), tlv(0xA0, sd))
    # WIN_CERTIFICATE：dwLength・wRevision 2.0・WIN_CERT_TYPE_PKCS_SIGNED_DATA、8 バイト境界まで詰める
    wc = struct.pack("<IHH", 8 + len(p7), 0x0200, 0x0002) + p7
    wc += b"\0" * (-len(wc) % 8)
    out = bytearray(pe + wc)
    struct.pack_into("<II", out, _pe_layout(pe), len(pe), len(wc))
    return bytes(out)


def signer_of(pe):
    """PE の署名の証明書の Subject の CN（署名がなければ None）"""
    sec = _pe_layout(pe)
    ptr, size = struct.unpack_from("<II", pe, sec)
    if size == 0:
        return None
    from cryptography.hazmat.primitives.serialization import pkcs7
    certs = pkcs7.load_der_pkcs7_certificates(pe[ptr + 8:ptr + struct.unpack_from("<I", pe, ptr)[0]])
    return certs[0].subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value if certs else None


# ---------------- OVMF の変数ストア ----------------

EFI_GLOBAL = uuid.UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c")
EFI_IMAGE_SECURITY_DB = uuid.UUID("d719b2cb-3d3a-4596-a3bc-dad00e67656f")
EFI_CERT_X509 = uuid.UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072")
SECURE_BOOT_ENABLE = uuid.UUID("f0a30bc7-af08-4556-99c4-001009c93a44")
CUSTOM_MODE = uuid.UUID("c076ec0c-7028-4399-a072-71ee5c448b9f")
AUTH_STORE = uuid.UUID("aaf32c78-947b-439a-a180-2e144ec37792")
# 鍵の持ち主（SignatureOwner）：Kura の GUID
KURA_OWNER = uuid.UUID("6b757261-0000-4b75-7261-536563426f6f")

NV, BS, RT, TIME_AUTH = 1, 2, 4, 0x20


def esl(cert):
    """EFI_SIGNATURE_LIST（X.509 の証明書 1 つ）"""
    der = cert.public_bytes(serialization.Encoding.DER)
    sig = KURA_OWNER.bytes_le + der
    return EFI_CERT_X509.bytes_le + struct.pack("<III", 28 + len(sig), 0, len(sig)) + sig


def _var(name, guid, attrs, data):
    n = (name + "\0").encode("utf-16le")
    # 時刻付きの認証つき変数は、最初の書込みの時刻（以後の更新はこれより新しい必要がある）
    ts = struct.pack("<HBBBBBBIhBB", 2026, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0) if attrs & TIME_AUTH else b"\0" * 16
    h = struct.pack("<HBBIQ", 0x55AA, 0x3F, 0, attrs, 0) + ts + struct.pack("<III", 0, len(n), len(data)) + guid.bytes_le
    v = h + n + data
    return v + b"\xff" * (-len(v) % 4)


def enroll(template, out, k):
    """空の OVMF の変数ストア（template）に PK・KEK・db（k の証明書）を書き、Secure Boot を有効にして out に書く"""
    d = bytearray(open(template, "rb").read())
    hlen = struct.unpack_from("<H", d, 48)[0]
    assert uuid.UUID(bytes_le=bytes(d[hlen:hlen + 16])) == AUTH_STORE, "unexpected variable store"
    p = hlen + 28
    assert struct.unpack_from("<H", d, p)[0] != 0x55AA, "the template variable store is not empty"
    blob = b"".join([
        _var("db", EFI_IMAGE_SECURITY_DB, NV | BS | RT | TIME_AUTH, esl(k["db"][1])),
        _var("KEK", EFI_GLOBAL, NV | BS | RT | TIME_AUTH, esl(k["KEK"][1])),
        _var("PK", EFI_GLOBAL, NV | BS | RT | TIME_AUTH, esl(k["PK"][1])),
        _var("SecureBootEnable", SECURE_BOOT_ENABLE, NV | BS, b"\x01"),
        _var("CustomMode", CUSTOM_MODE, NV | BS, b"\x00"),
    ])
    assert all(b == 0xFF for b in d[p:p + len(blob)])
    d[p:p + len(blob)] = blob
    open(out, "wb").write(bytes(d))
