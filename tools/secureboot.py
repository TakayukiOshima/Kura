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


def add_var(store, out, name, guid, attrs, data):
    """変数ストア store（鍵がすでに入っているもの、例：Microsoft の鍵を登録した OVMF_VARS_4M.ms.fd）の最後の変数の後ろに、
    認証のない変数 name を足して out に書く（例：shim の MokList。ファームウェアの外で書くので、RT のない NV | BS の変数も作れる）"""
    d = bytearray(open(store, "rb").read())
    hlen = struct.unpack_from("<H", d, 48)[0]
    assert uuid.UUID(bytes_le=bytes(d[hlen:hlen + 16])) == AUTH_STORE, "unexpected variable store"
    size = struct.unpack_from("<I", d, hlen + 16)[0]
    p = hlen + 28
    while struct.unpack_from("<H", d, p)[0] == 0x55AA:
        nsz, dsz = struct.unpack_from("<II", d, p + 36)
        p += 60 + nsz + dsz
        p += -p % 4
    v = _var(name, guid, attrs, data)
    assert p + len(v) <= hlen + size and all(b == 0xFF for b in d[p:p + len(v)]), "no room in the variable store"
    d[p:p + len(v)] = v
    open(out, "wb").write(bytes(d))


def list_vars(store):
    """変数ストアの (名前, GUID, 属性, データの長さ) の並び（状態が VAR_ADDED のもの）"""
    d = open(store, "rb").read()
    hlen = struct.unpack_from("<H", d, 48)[0]
    p = hlen + 28
    out = []
    while struct.unpack_from("<H", d, p)[0] == 0x55AA:
        state, attrs = struct.unpack_from("<BxI", d, p + 2)
        nsz, dsz = struct.unpack_from("<II", d, p + 36)
        g = uuid.UUID(bytes_le=bytes(d[p + 44:p + 60]))
        name = d[p + 60:p + 60 + nsz].decode("utf-16le").rstrip("\0")
        if state == 0x3F:
            out.append((name, g, attrs, dsz))
        p += 60 + nsz + dsz
        p += -p % 4
    return out


# shim（Microsoft の UEFI CA で署名された一段目のブートローダ）の MokList（Machine Owner Key）の GUID
SHIM_LOCK = uuid.UUID("605dab50-e046-4300-abb6-3dd810dd8b23")

# SBAT（shim が二段目に求める、失効の世代の表。CSV）
SBAT = (b"sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n"
        b"kura.boot,1,Kura,kura-boot,0.1,https://github.com/TakayukiOshima/Kura\n")


def add_sbat(pe, sbat=SBAT):
    """署名前の PE に .sbat 節（SBAT の CSV）を足す。shim 15.3 以降は Secure Boot の下で .sbat のない二段目を拒むので、
    shim から起動できるようにブートローダに入れておく（ファームウェアが直接起動するときは使われない）。中身のない節の位置も直す"""
    d = bytearray(pe)
    off = struct.unpack_from("<I", d, 0x3C)[0]
    nsec = struct.unpack_from("<H", d, off + 6)[0]
    optsz = struct.unpack_from("<H", d, off + 20)[0]
    opt = off + 24
    sa, fa = struct.unpack_from("<II", d, opt + 32)
    soh = struct.unpack_from("<I", d, opt + 60)[0]
    secs = opt + optsz
    names = [bytes(d[secs + 40 * i:secs + 40 * i + 8]).rstrip(b"\0") for i in range(nsec)]
    if b".sbat" in names:
        return bytes(d)
    # 中身のない節（.bss のような .data）のファイルの位置 0 を、ヘッダの後ろにする（shim の PE ローダは位置 0 の節を
    # 「ヘッダの中にある節」として拒む。中身がないので Authenticode のハッシュもファームウェアの読込みも変わらない）
    for i in range(nsec):
        sh = secs + 40 * i
        if struct.unpack_from("<I", d, sh + 16)[0] == 0 and struct.unpack_from("<I", d, sh + 20)[0] == 0:
            struct.pack_into("<I", d, sh + 20, soh)
    assert struct.unpack_from("<I", d, opt + 112 + 4 * 8 + 4)[0] == 0, "add .sbat before signing"
    hdr = secs + 40 * nsec
    assert hdr + 40 <= soh and all(b == 0 for b in d[hdr:hdr + 40]), "no room for another section header"
    end_va = max(struct.unpack_from("<I", d, secs + 40 * i + 12)[0] + struct.unpack_from("<I", d, secs + 40 * i + 8)[0] for i in range(nsec))
    va = (end_va + sa - 1) // sa * sa
    d += b"\0" * (-len(d) % fa)
    raw = len(d)
    body = sbat + b"\0" * (-len(sbat) % fa)
    d += body
    d[hdr:hdr + 40] = struct.pack("<8sIIIIIIHHI", b".sbat", len(sbat), va, len(body), raw, 0, 0, 0, 0, 0x40000040)
    struct.pack_into("<H", d, off + 6, nsec + 1)
    struct.pack_into("<I", d, opt + 56, (va + len(sbat) + sa - 1) // sa * sa)
    struct.pack_into("<I", d, opt + 8, struct.unpack_from("<I", d, opt + 8)[0] + len(body))
    return bytes(d)


# ---------------- dbx（失効リスト）の更新 ----------------

EFI_CERT_SHA256 = uuid.UUID("c1c41626-504c-4092-aca9-41f936934328")
EFI_CERT_TYPE_PKCS7 = uuid.UUID("4aafd29d-68df-49ee-8aa9-347d375665a7")
OID_DATA = "1.2.840.113549.1.7.1"
APPEND_WRITE = 0x40
DBX_ATTRS = NV | BS | RT | TIME_AUTH | APPEND_WRITE


def esl_sha256(digests):
    """EFI_SIGNATURE_LIST（EFI_CERT_SHA256、Authenticode のハッシュの並び）"""
    sigs = b"".join(KURA_OWNER.bytes_le + d for d in digests)
    return EFI_CERT_SHA256.bytes_le + struct.pack("<III", 28 + len(sigs), 0, 48) + sigs


def efi_time(t):
    """EFI_TIME（Pad1・Nanosecond・TimeZone・Daylight・Pad2 は 0 でなければならない）"""
    return struct.pack("<HBBBBBBIhBB", t.year, t.month, t.day, t.hour, t.minute, t.second, 0, 0, 0, 0, 0)


def signed_data(content, key, cert):
    """detached の PKCS#7 SignedData（認証つき属性なし：content の SHA-256 に RSA PKCS#1 v1.5 で署名）。
    認証つき変数では ContentInfo で包まない SignedData そのもの（EDK2 は先頭から 13 バイト目に SHA-256 の OID があることを確かめる）"""
    sig = key.sign(content, padding.PKCS1v15(), hashes.SHA256())
    signer = seq(integer(1), seq(cert.issuer.public_bytes(), integer(cert.serial_number)), seq(oid(OID_SHA256), NULL),
                 seq(oid(OID_RSA), NULL), octets(sig))
    sd = seq(integer(1), set_of(seq(oid(OID_SHA256), NULL)), seq(oid(OID_DATA)),
             tlv(0xA0, cert.public_bytes(serialization.Encoding.DER)), set_of(signer))
    return sd


def auth_var(data, key, cert, name, guid, when=None, attrs=DBX_ATTRS):
    """変数 name に data（EFI_SIGNATURE_LIST の並び）を足す、SetVariable にそのまま渡す EFI_VARIABLE_AUTHENTICATION_2 + データ。
    署名の対象は VariableName（UTF-16、NUL なし）|| VendorGuid || Attributes || TimeStamp || Data。
    KEK を変えるのは PK の鍵、db・dbx を変えるのは KEK の鍵（ファームウェアはそうでなければ拒む）。key は秘密鍵か ExternalKey"""
    when = when or datetime.datetime(2026, 6, 1)
    ts = efi_time(when)
    msg = name.encode("utf-16le") + guid.bytes_le + struct.pack("<I", attrs) + ts + data
    p7 = signed_data(msg, key, cert)
    wc = struct.pack("<IHH", 24 + len(p7), 0x0200, 0x0EF1) + EFI_CERT_TYPE_PKCS7.bytes_le + p7
    return ts + wc + data


def dbx_auth(digests, key, cert, when=None, name="dbx", guid=EFI_IMAGE_SECURITY_DB, attrs=DBX_ATTRS, certs=()):
    """dbx に digests（PE の Authenticode のハッシュ）と certs（X.509 の証明書：その鍵で署名したものをすべて失効させる）を足す更新
    （ESP の \\kura\\dbx.upd）。署名する鍵は KEK"""
    data = (esl_sha256(digests) if digests else b"") + b"".join(esl(c) for c in certs)
    return auth_var(data, key, cert, name, guid, when, attrs)


def db_auth(certs, key, cert, when=None, digests=()):
    """db に certs（X.509）と digests（Authenticode のハッシュ）を足す更新（\\kura\\db.upd）。署名する鍵は KEK"""
    data = b"".join(esl(c) for c in certs) + (esl_sha256(digests) if digests else b"")
    return auth_var(data, key, cert, "db", EFI_IMAGE_SECURITY_DB, when)


def kek_auth(certs, key, cert, when=None):
    """KEK に certs（X.509）を足す更新（\\kura\\KEK.upd）。署名する鍵は PK"""
    return auth_var(b"".join(esl(c) for c in certs), key, cert, "KEK", EFI_GLOBAL, when)


def kek_set_auth(certs, key, cert, when=None):
    """KEK を certs（X.509）で置き換える更新（\\kura\\KEK.set、追記でない書込み）。署名する鍵は PK。時刻は今の KEK より新しいこと"""
    return auth_var(b"".join(esl(c) for c in certs), key, cert, "KEK", EFI_GLOBAL, when, NV | BS | RT | TIME_AUTH)


def pk_set_auth(cert, key, pk_cert, when=None):
    """PK を cert（X.509 1 つ）で置き換える更新（\\kura\\PK.set）。署名する鍵は今の PK。時刻は今の PK より新しいこと"""
    return auth_var(esl(cert), key, pk_cert, "PK", EFI_GLOBAL, when, NV | BS | RT | TIME_AUTH)


# ---------------- 鍵の運用：外部の署名器と鍵の追加 ----------------


class ExternalKey:
    """秘密鍵を手元に置かない署名（HSM・オフラインの署名の機械）：cmd に署名する内容を標準入力で渡し、標準出力の
    RSA PKCS#1 v1.5（SHA-256）の署名を受け取る。例：openssl dgst -sha256 -sign 鍵、PKCS#11 の道具（pkcs11-tool --sign -m SHA256-RSA-PKCS）。
    cryptography の秘密鍵と同じ sign(data, padding, hash) の形なので、sign()・signed_data() にそのまま渡せる"""

    def __init__(self, cmd, cert):
        self.cmd = cmd
        self.cert = cert

    def sign(self, data, pad=None, alg=None):
        import shlex
        import subprocess
        r = subprocess.run(shlex.split(self.cmd), input=data, capture_output=True, check=True)
        sig = r.stdout
        # 署名が証明書の公開鍵で確かめられること（署名器の取り違え・壊れた出力を先に見つける）
        self.cert.public_key().verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
        return sig


def load_cert(path):
    b = open(path, "rb").read()
    return x509.load_pem_x509_certificate(b) if b.lstrip().startswith(b"-----") else x509.load_der_x509_certificate(b)


def new_key(d, name, cn, days=365 * 10):
    """d に新しい鍵 name.key と自己署名の証明書 name.crt を作る（鍵の入れ替え用。すでにあれば何もしない）"""
    kp, cp = os.path.join(d, name + ".key"), os.path.join(d, name + ".crt")
    if os.path.exists(kp) and os.path.exists(cp):
        return serialization.load_pem_private_key(open(kp, "rb").read(), None), load_cert(cp)
    os.makedirs(d, exist_ok=True)
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nm = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(nm).issuer_name(nm).public_key(k.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
         .sign(k, hashes.SHA256()))
    with open(kp, "wb") as f:
        f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    os.chmod(kp, 0o600)
    with open(cp, "wb") as f:
        f.write(c.public_bytes(serialization.Encoding.PEM))
    return k, c


def signer_from(a, role):
    """コマンドラインの署名者：--sign-cmd と --sign-cert（外部の署名器）、--sign-key と --sign-cert（鍵のファイル）、--keys（その role の鍵）"""
    if a.sign_cmd:
        assert a.sign_cert, "--sign-cmd needs --sign-cert"
        c = load_cert(a.sign_cert)
        return ExternalKey(a.sign_cmd, c), c
    if a.sign_key:
        assert a.sign_cert, "--sign-key needs --sign-cert"
        return serialization.load_pem_private_key(open(a.sign_key, "rb").read(), None), load_cert(a.sign_cert)
    assert a.keys, "give --keys, --sign-key or --sign-cmd"
    return keys(a.keys)[role]


def main():
    import argparse
    import importlib
    import sys
    ap = argparse.ArgumentParser(description="Secure Boot の鍵の運用：PK・KEK・db・dbx の更新（ESP の \\kura\\PK.set・KEK.upd・KEK.set・db.upd・dbx.upd）、"
                                 "ブートローダの署名、鍵の追加")
    ap.add_argument("cmd", choices=["dbx", "db", "kek", "kek-set", "pk-set", "sign", "newkey"])
    ap.add_argument("--keys", help="PK・KEK・db の鍵のディレクトリ（dbx・db は KEK、kek は PK、sign は db で署名する）")
    ap.add_argument("--sign-key", help="署名する鍵（PEM）。--keys の代わり")
    ap.add_argument("--sign-cmd", help="外部の署名器のコマンド（標準入力の内容に RSA PKCS#1 v1.5・SHA-256 で署名して標準出力に書く）")
    ap.add_argument("--sign-cert", help="--sign-key・--sign-cmd の鍵の証明書（PEM か DER）")
    ap.add_argument("--out", help="出力")
    ap.add_argument("--hash", action="append", default=[], help="dbx・db：Authenticode の SHA-256（16 進）")
    ap.add_argument("--efi", action="append", default=[], help="dbx・db：PE（Authenticode のハッシュを計算する）。sign：署名する PE")
    ap.add_argument("--cert", action="append", default=[], help="dbx・db・kek：X.509 の証明書（dbx ではその鍵の署名をすべて失効させる）")
    ap.add_argument("--time", help="認証つき変数の時刻（YYYY-MM-DDTHH:MM:SS、既定は今）")
    ap.add_argument("--name", help="newkey：鍵の名前（ファイル名）")
    ap.add_argument("--cn", help="newkey：証明書の CN")
    a = ap.parse_args()
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    when = datetime.datetime.fromisoformat(a.time) if a.time else datetime.datetime.utcnow().replace(microsecond=0)
    if a.cmd == "newkey":
        assert a.keys and a.name, "newkey needs --keys and --name"
        _, c = new_key(a.keys, a.name, a.cn or "Kura Secure Boot %s" % a.name)
        print("key %s/%s.key, certificate %s.crt (%s)" % (a.keys, a.name, a.name, c.subject.rfc4514_string()))
        return
    assert a.out, "give --out"
    auth = importlib.import_module("kura").authenticode
    if a.cmd == "sign":
        assert len(a.efi) == 1, "sign takes one --efi"
        k, c = signer_from(a, "db")
        open(a.out, "wb").write(sign(open(a.efi[0], "rb").read(), k, c, auth))
        print("signed %s with %s: %s" % (a.efi[0], c.subject.rfc4514_string(), a.out))
        return
    ds = [bytes.fromhex(h) for h in a.hash] + [auth(open(p, "rb").read()) for p in a.efi]
    assert all(len(d) == 32 for d in ds), "hashes are SHA-256"
    cs = [load_cert(p) for p in a.cert]
    if a.cmd == "pk-set":
        assert len(cs) == 1 and not ds, "pk-set takes exactly one --cert (the new PK)"
        k, c = signer_from(a, "PK")
        data = pk_set_auth(cs[0], k, c, when)
    elif a.cmd in ("kek", "kek-set"):
        assert cs and not ds, "kek and kek-set take --cert only"
        k, c = signer_from(a, "PK")
        data = (kek_auth if a.cmd == "kek" else kek_set_auth)(cs, k, c, when)
    else:
        assert ds or cs, "give at least one --hash, --efi or --cert"
        k, c = signer_from(a, "KEK")
        data = dbx_auth(ds, k, c, when, certs=cs) if a.cmd == "dbx" else db_auth(cs, k, c, when, digests=ds)
    open(a.out, "wb").write(data)
    print("%s update with %d hash(es) and %d certificate(s) signed by %s: %s" % (
        {"kek": "KEK", "kek-set": "KEK replacement", "pk-set": "PK replacement"}.get(a.cmd, a.cmd), len(ds), len(cs), c.subject.rfc4514_string(), a.out))


if __name__ == "__main__":
    main()
