"""遠隔証明の検証者（SR-07）。Kura の証明のエージェント（servers/attest、TCP の 7700 番）に問い合わせ、次を確かめる：

  1. AK が EK と同じ TPM にあること：EK（RSA 2048）に宛てて AK の名前で MakeCredential した資格情報を、エージェントが
     ActivateCredential で開けること（別の名前で作った資格情報は TPM が開かないことも）
  2. Quote：検証者の nonce（毎回新しい乱数）が入り、AK の ECDSA（P-256・SHA-256）の署名が正しく、署名者が AK（保証階層の主鍵の
     qualified name）であること
  3. イベントログ：再生した PCR の値の SHA-256 が Quote の pcrDigest と一致すること（ログは Quote で裏付けられる）
  4. ログの中身が期待どおり：PCR 9 にカーネル・initrd・署名ファイルの SHA-256、PCR 4 にブートローダの Authenticode のハッシュ、
     PCR 8 にブートローダの終わり、PCR 7 に Secure Boot の状態（変数 SecureBoot）

  5. EK が本物の TPM のもの（--ek-ca で信頼する製造者の CA を渡したとき）：製造者が TPM の NV に入れた EK の証明書（X.509）が
     信頼する CA まで署名でたどれ（期間・CA の基本制約・keyCertSign も）、証明書の公開鍵が TPM の EK と同じであること。
     証明書の SAN（directoryName）から TPM の製造者・型番・版を表示する

使い方：python3 tools/attest.py [--ek-ca CA の証明書（PEM、複数可）] [ホスト] [ポート] [ESP のディレクトリ]（参照値を ESP のファイルから計算する）
--ek-ca を渡さなければ EK の信頼（EK 証明書・製造者の CA、または初回に登録した EK）は確かめず、EK の公開鍵を表示するだけ。
"""
import datetime, hashlib, hmac, os, socket, struct, sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography import x509
from cryptography.x509.oid import ObjectIdentifier

TPM_ALG_SHA256 = 0x000B
RH_ENDORSEMENT = 0x4000000B
EV_NO_ACTION = 0x3
EV_SEPARATOR = 0x4
EV_IPL = 0xD
EV_EFI_VARIABLE_DRIVER_CONFIG = 0x80000001
EV_EFI_BOOT_SERVICES_APPLICATION = 0x80000003
QUOTE_PCRS = list(range(10))


# ---------------- エージェントとの通信 ----------------

class Agent:
    def __init__(self, host, port, timeout=60):
        self.s = socket.create_connection((host, port), timeout=timeout)

    def _recv(self, n):
        b = bytearray()
        while len(b) < n:
            x = self.s.recv(n - len(b))
            if not x:
                raise ConnectionError("agent closed the connection")
            b += x
        return bytes(b)

    def req(self, op, body=b""):
        self.s.sendall(op.encode() + struct.pack(">H", len(body)) + body)
        st, n = struct.unpack(">BI", self._recv(5))
        return st, self._recv(n)

    def close(self):
        self.s.close()


# ---------------- TPM の構造 ----------------

def name_of(pub):
    """オブジェクトの名前：nameAlg || H(TPMT_PUBLIC)"""
    return struct.pack(">H", TPM_ALG_SHA256) + hashlib.sha256(pub).digest()


def tpm2b(b, at):
    n = struct.unpack_from(">H", b, at)[0]
    return b[at + 2:at + 2 + n], at + 2 + n


def ak_key(pub):
    """AK（ECC P-256）の TPMT_PUBLIC から公開鍵"""
    typ, alg, attrs = struct.unpack_from(">HHI", pub, 0)
    assert typ == 0x0023 and alg == TPM_ALG_SHA256, "AK is not an ECC key with SHA-256 names"
    assert attrs & 0x50072 == 0x50072, "AK is not a fixedTPM restricted signing key (attributes %#x)" % attrs
    _, at = tpm2b(pub, 8)
    sym, scheme, shash, curve, kdf = struct.unpack_from(">HHHHH", pub, at)
    assert scheme == 0x0018 and shash == TPM_ALG_SHA256 and curve == 0x0003, "AK is not ECDSA P-256 / SHA-256"
    x, at = tpm2b(pub, at + 10)
    y, at = tpm2b(pub, at)
    return ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()


def ek_key(pub):
    """EK（RSA 2048）の TPMT_PUBLIC から公開鍵"""
    typ, alg, attrs = struct.unpack_from(">HHI", pub, 0)
    assert typ == 0x0001 and alg == TPM_ALG_SHA256, "EK is not an RSA key with SHA-256 names"
    _, at = tpm2b(pub, 8)
    sym, bits, mode, scheme, keybits, exp = struct.unpack_from(">HHHHHI", pub, at)
    n, _ = tpm2b(pub, at + 14)
    return rsa.RSAPublicNumbers(exp or 65537, int.from_bytes(n, "big")).public_key()


# TCG EK Credential Profile：SAN の directoryName の属性（製造者・型番・版）と、EK の証明書の拡張鍵用途
OID_TPM_MANUFACTURER = ObjectIdentifier("2.23.133.2.1")
OID_TPM_MODEL = ObjectIdentifier("2.23.133.2.2")
OID_TPM_VERSION = ObjectIdentifier("2.23.133.2.3")
OID_EK_CERTIFICATE = ObjectIdentifier("2.23.133.8.1")


def load_cas(paths):
    """信頼する CA の証明書（PEM。1 つのファイルに複数可）を読む"""
    cas = []
    for p in paths:
        cas += x509.load_pem_x509_certificates(open(p, "rb").read())
    return cas


def _valid_now(cert, now):
    nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
    na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    return nb <= now <= na


def _is_ca(cert):
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return False
    return bc.ca and ku.key_cert_sign


def ek_chain(cert, cas, now=None):
    """EK の証明書から信頼する CA まで署名でたどる。たどった CA の主体名の列を返す（たどれなければ ValueError）。
    EK の証明書は SAN が critical で DNS 名がないため、TLS 向けの検証（x509.verification）は使わず、ここで 1 段ずつ確かめる：
    発行者名が一致する CA の鍵で署名が通ること、どの証明書も期間内、CA は基本制約 CA:TRUE と keyCertSign を持つこと"""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    if not _valid_now(cert, now):
        raise ValueError("certificate %s is outside its validity period" % cert.subject.rfc4514_string())
    path = []
    cur = cert
    for _ in range(8):
        issuer = None
        for ca in cas:
            if ca.subject != cur.issuer or not _is_ca(ca) or not _valid_now(ca, now):
                continue
            try:
                cur.verify_directly_issued_by(ca)
            except Exception:
                continue
            issuer = ca
            break
        if issuer is None:
            raise ValueError("no trusted CA issued %s (issuer %s)" % (cur.subject.rfc4514_string(), cur.issuer.rfc4514_string()))
        path.append(issuer.subject.rfc4514_string())
        # 信頼する CA に届いた。自己署名の根まで渡されていれば、それも続けて確かめる
        if issuer.subject == issuer.issuer:
            return path
        cur = issuer
        if not any(ca.subject == cur.issuer for ca in cas):
            return path
    raise ValueError("certificate chain is too long")


def ek_cert_info(cert):
    """EK の証明書の SAN（directoryName）から TPM の製造者・型番・版、EKU に TCG の EK 証明書の用途があるか"""
    info = {}
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        for name in san.get_values_for_type(x509.DirectoryName):
            for oid, key in ((OID_TPM_MANUFACTURER, "manufacturer"), (OID_TPM_MODEL, "model"), (OID_TPM_VERSION, "version")):
                for a in name.get_attributes_for_oid(oid):
                    info[key] = a.value
    except x509.ExtensionNotFound:
        pass
    try:
        info["ek_eku"] = OID_EK_CERTIFICATE in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        info["ek_eku"] = False
    return info


def same_rsa_key(a, b):
    na, nb = a.public_numbers(), b.public_numbers()
    return na.n == nb.n and na.e == nb.e


def kdfa(key, label, ctx_u, ctx_v, bits):
    """TPM の KDFa（SP 800-108 のカウンタモード、HMAC-SHA256）"""
    out = b""
    i = 1
    while len(out) * 8 < bits:
        out += hmac.new(key, struct.pack(">I", i) + label + b"\0" + ctx_u + ctx_v + struct.pack(">I", bits), hashlib.sha256).digest()
        i += 1
    return out[:bits // 8]


def make_credential(ek_pub, name, secret):
    """TPM2_MakeCredential をホストで：(credentialBlob、encryptedSecret)。EK の秘密鍵を持つ TPM が、name の鍵を読み込んでいるときだけ開ける"""
    seed = os.urandom(32)
    enc = ek_pub.encrypt(seed, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=b"IDENTITY\0"))
    sym = kdfa(seed, b"STORAGE", name, b"", 128)
    c = Cipher(algorithms.AES(sym), modes.CFB(b"\0" * 16)).encryptor()
    enc_id = c.update(struct.pack(">H", len(secret)) + secret) + c.finalize()
    hk = kdfa(seed, b"INTEGRITY", b"", b"", 256)
    integrity = hmac.new(hk, enc_id + name, hashlib.sha256).digest()
    return struct.pack(">H", len(integrity)) + integrity + enc_id, enc


def parse_attest(a):
    """TPMS_ATTEST（Quote）：{signer, nonce, clock, reset, restart, safe, firmware, pcrs, digest}"""
    magic, typ = struct.unpack_from(">IH", a, 0)
    assert magic == 0xFF544347 and typ == 0x8018, "not a TPM-generated quote"
    signer, at = tpm2b(a, 6)
    nonce, at = tpm2b(a, at)
    clock, reset, restart, safe = struct.unpack_from(">QIIB", a, at)
    fw = struct.unpack_from(">Q", a, at + 17)[0]
    at += 25
    count = struct.unpack_from(">I", a, at)[0]
    assert count == 1, "quote selects %d PCR banks" % count
    alg, size = struct.unpack_from(">HB", a, at + 4)
    assert alg == TPM_ALG_SHA256, "quote is not over the SHA-256 bank"
    mask = int.from_bytes(a[at + 7:at + 7 + size], "little")
    digest, end = tpm2b(a, at + 7 + size)
    assert end == len(a), "trailing data in the quote"
    return {"signer": signer, "nonce": nonce, "clock": clock, "reset": reset, "restart": restart, "safe": safe,
            "firmware": fw, "pcrs": [i for i in range(24) if mask >> i & 1], "digest": digest}


def verify_signature(ak, attest, sig):
    alg, h = struct.unpack_from(">HH", sig, 0)
    assert alg == 0x0018 and h == TPM_ALG_SHA256, "signature is not ECDSA / SHA-256"
    r, at = tpm2b(sig, 4)
    s, at = tpm2b(sig, at)
    ak.verify(encode_dss_signature(int.from_bytes(r, "big"), int.from_bytes(s, "big")), attest, ec.ECDSA(hashes.SHA256()))


# ---------------- イベントログ ----------------

def parse_log(log):
    """TCG2（crypto agile）のイベントログ → [(PCR, 種類, SHA-256 の計測値, データ)]"""
    hsize = struct.unpack_from("<I", log, 28)[0]
    spec = log[32:32 + hsize]
    assert spec[:16] == b"Spec ID Event03\0", "not a crypto-agile event log"
    nalg = struct.unpack_from("<I", spec, 24)[0]
    sizes = {}
    for i in range(nalg):
        a, s = struct.unpack_from("<HH", spec, 28 + 4 * i)
        sizes[a] = s
    p = 32 + hsize
    out = []
    while p < len(log):
        pcr, typ, cnt = struct.unpack_from("<III", log, p)
        q = p + 12
        d = None
        for _ in range(cnt):
            a = struct.unpack_from("<H", log, q)[0]
            if a == TPM_ALG_SHA256:
                d = log[q + 2:q + 2 + sizes[a]]
            q += 2 + sizes[a]
        n = struct.unpack_from("<I", log, q)[0]
        out.append((pcr, typ, d, log[q + 4:q + 4 + n]))
        p = q + 4 + n
    assert p == len(log), "event log is truncated"
    return out


def replay(events, pcrs=QUOTE_PCRS):
    val = {i: bytes(32) for i in pcrs}
    for pcr, typ, d, data in events:
        if typ == EV_NO_ACTION:
            # StartupLocality：PCR 0 の初期値はその locality
            if pcr == 0 and data[:16] == b"StartupLocality\0":
                val[0] = bytes(31) + data[16:17]
            continue
        if pcr in val:
            val[pcr] = hashlib.sha256(val[pcr] + d).digest()
    return val


def uefi_var(data):
    """UEFI_VARIABLE_DATA → (名前, データ)"""
    nlen, dlen = struct.unpack_from("<QQ", data, 16)
    name = data[32:32 + 2 * nlen].decode("utf-16le")
    return name, data[32 + 2 * nlen:32 + 2 * nlen + dlen]


# ---------------- 検証 ----------------

def reference(esp, authenticode=None):
    """ESP のファイルから参照値：{kernel, initrd, sig, loader}（loader は Authenticode のハッシュ）。esp はディレクトリか {相対パス: 中身}"""
    if authenticode is None:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from kura import authenticode
    def rd(rel):
        if isinstance(esp, dict):
            return esp[rel.upper()]
        return open(os.path.join(esp, rel), "rb").read()
    def has(rel):
        return rel.upper() in esp if isinstance(esp, dict) else os.path.exists(os.path.join(esp, rel))
    ref = {"kernel": hashlib.sha256(rd("kura/kernel.elf")).digest(), "initrd": hashlib.sha256(rd("kura/initrd.img")).digest(),
           "sig": hashlib.sha256(rd("kura/boot.sig")).digest(), "loader": authenticode(rd("EFI/BOOT/BOOTX64.EFI")), "shim": None}
    # shim から起動する ESP（BOOTX64.EFI が shim、Kura のブートローダは grubx64.efi）：PCR 4 は shim の後に Kura のブートローダ
    if has("EFI/BOOT/GRUBX64.EFI"):
        ref["shim"] = ref["loader"]
        ref["loader"] = authenticode(rd("EFI/BOOT/GRUBX64.EFI"))
    return ref


def check_ek_cert(der, ek, cas, check):
    """EK の証明書（DER）を確かめる：信頼する CA まで署名でたどれ、公開鍵が TPM の EK と同じこと。偽物を受け付けないことも"""
    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception as ex:
        check(False, "EK certificate is a valid X.509 certificate (%r)" % ex)
        return
    try:
        path = ek_chain(cert, cas)
        check(True, "EK certificate chains to a trusted TPM manufacturer CA (%s)" % " <- ".join(reversed(path)))
    except ValueError as ex:
        check(False, "EK certificate chains to a trusted TPM manufacturer CA: %s" % ex)
    key = cert.public_key()
    check(isinstance(key, rsa.RSAPublicKey) and same_rsa_key(key, ek), "EK certificate certifies this TPM's EK (same RSA 2048 public key)")
    info = ek_cert_info(cert)
    check(info["ek_eku"] and "manufacturer" in info, "EK certificate is a TCG EK credential: TPM manufacturer %s, model %s, version %s"
          % (info.get("manufacturer"), info.get("model"), info.get("version")))
    # 偽物：同じ名前の CA を名乗る別の鍵で署名し直した証明書（同じ EK の鍵）は信頼する CA までたどれない
    fake_ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    forged = (x509.CertificateBuilder().subject_name(cert.subject).issuer_name(cert.issuer).public_key(ek)
              .serial_number(x509.random_serial_number()).not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1))
              .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365))
              .sign(fake_ca_key, hashes.SHA256()))
    try:
        ek_chain(forged, cas)
        rejected = False
    except ValueError:
        rejected = True
    check(rejected, "an EK certificate signed by an untrusted key under the manufacturer CA's name does not chain")
    # 本物の証明書でも、別の TPM の EK（別の鍵）とは結び付かない
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    check(not same_rsa_key(key, other), "the genuine EK certificate does not certify another TPM's EK")


def verify(host, port, ref, report, secure_boot=None, negative=True, ek_cas=None):
    """エージェントに問い合わせて確かめる。report(ok, msg) を検査ごとに呼ぶ。全部よければ True。
    ek_cas（信頼する製造者の CA の証明書の列）を渡せば、EK の証明書で EK が本物の TPM のものであることも確かめる。
    negative なら、別の名前で作った資格情報を TPM が開かないことも確かめる。これは EK での完全性の検査の失敗として TPM の
    辞書攻撃の失敗回数を 1 つ増やす（TCG の EK のテンプレートは noDA でない）ので、同じ TPM で何度も行わないこと"""
    results = []

    def check(ok, msg):
        results.append(bool(ok))
        report(bool(ok), msg)

    ag = Agent(host, port)
    try:
        st, body = ag.req("P")
        check(st == 0, "AK and EK public areas received")
        al = struct.unpack_from(">H", body, 0)[0]
        akpub = body[2:2 + al]
        el = struct.unpack_from(">H", body, 2 + al)[0]
        ekpub = body[4 + al:4 + al + el]
        ak, ek = ak_key(akpub), ek_key(ekpub)
        akname = name_of(akpub)
        report(True, "EK %s.. (RSA 2048), AK %s.. (ECC P-256, restricted signing)" % (name_of(ekpub).hex()[4:20], akname.hex()[4:20]))
        # 0. EK が本物の TPM のもの（製造者の EK の証明書）
        if ek_cas is not None:
            st, der = ag.req("C")
            check(st == 0 and len(der) > 0, "EK certificate received from the TPM's NV (%d bytes)" % len(der))
            if st == 0 and der:
                check_ek_cert(der, ek, ek_cas, check)
        # 1. AK と EK の結び付き
        secret = os.urandom(32)
        blob, enc = make_credential(ek, akname, secret)
        st, cert = ag.req("A", struct.pack(">H", len(blob)) + blob + enc)
        check(st == 0 and cert == secret, "ActivateCredential: the TPM holding the EK opened a credential bound to the AK's name")
        if negative:
            wrong = bytearray(akname)
            wrong[-1] ^= 1
            blob2, enc2 = make_credential(ek, bytes(wrong), os.urandom(32))
            st2, _ = ag.req("A", struct.pack(">H", len(blob2)) + blob2 + enc2)
            check(st2 != 0, "a credential bound to another key's name is not opened")
        # 2. Quote
        nonce = os.urandom(32)
        mask = sum(1 << i for i in QUOTE_PCRS)
        st, q = ag.req("Q", struct.pack(">I", mask) + nonce)
        check(st == 0, "Quote of PCR 0-9 received")
        qal = struct.unpack_from(">H", q, 0)[0]
        attest, sig = q[2:2 + qal], q[2 + qal:]
        try:
            verify_signature(ak, attest, sig)
            sig_ok = True
        except Exception:
            sig_ok = False
        check(sig_ok, "quote signature verifies with the AK (ECDSA P-256)")
        tampered = bytearray(attest)
        tampered[-1] ^= 1
        try:
            verify_signature(ak, bytes(tampered), sig)
            forged = True
        except Exception:
            forged = False
        check(not forged, "a modified quote does not verify")
        info = parse_attest(attest)
        check(info["nonce"] == nonce, "quote carries this verifier's fresh nonce")
        qn = struct.pack(">H", TPM_ALG_SHA256) + hashlib.sha256(struct.pack(">I", RH_ENDORSEMENT) + akname).digest()
        check(info["signer"] == qn and info["pcrs"] == QUOTE_PCRS, "quote is signed by the AK (qualified name) over PCR 0-9")
        # 3. イベントログ
        st, log = ag.req("L")
        events = parse_log(log)
        val = replay(events)
        digest = hashlib.sha256(b"".join(val[i] for i in QUOTE_PCRS)).digest()
        check(st == 0 and digest == info["digest"], "event log (%d bytes, %d events) replays to the quoted PCR digest" % (len(log), len(events)))
        # 改ざんしたログ（PCR 9 の計測値を 1 つ変える）は Quote と合わない
        bad = [(p, t, bytes(32) if p == 9 and t == EV_IPL else d, x) for p, t, d, x in events]
        check(hashlib.sha256(b"".join(replay(bad)[i] for i in QUOTE_PCRS)).digest() != info["digest"],
              "a log with a forged kernel measurement does not match the quote")
        # 4. 中身
        ipl = [d for p, t, d, x in events if p == 9 and t == EV_IPL]
        check(ipl == [ref["kernel"], ref["initrd"], ref["sig"]], "PCR 9: kernel.elf, initrd.img, boot.sig are the expected images")
        apps = [d for p, t, d, x in events if p == 4 and t == EV_EFI_BOOT_SERVICES_APPLICATION]
        check(apps and apps[-1] == ref["loader"], "PCR 4: the boot loader is the expected one (Authenticode %s..)" % ref["loader"].hex()[:16])
        if ref.get("shim") is not None:
            check(len(apps) >= 2 and apps[-2] == ref["shim"], "PCR 4: started by the expected shim (Authenticode %s..)" % ref["shim"].hex()[:16])
        check(any(p == 8 and x == b"kura: boot loader done" for p, t, d, x in events), "PCR 8: the boot loader closed the sealed secrets")
        sb = [uefi_var(x)[1] for p, t, d, x in events if p == 7 and t == EV_EFI_VARIABLE_DRIVER_CONFIG and uefi_var(x)[0] == "SecureBoot"]
        state = sb[0] == b"\x01" if sb else False
        if secure_boot is None:
            report(True, "PCR 7: UEFI Secure Boot %s" % ("enabled" if state else "disabled"))
        else:
            check(state == secure_boot, "PCR 7: UEFI Secure Boot is %s as expected" % ("enabled" if secure_boot else "disabled"))
        ok = all(results)
        ag.req("D", b"\x01" if ok else b"\x00")
        return ok
    finally:
        ag.close()


def main():
    args = sys.argv[1:]
    cas = []
    while len(args) >= 2 and args[0] == "--ek-ca":
        cas.append(args[1])
        args = args[2:]
    host = args[0] if len(args) > 0 else "127.0.0.1"
    port = int(args[1]) if len(args) > 1 else 17700
    esp = args[2] if len(args) > 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build", "esp")
    ok = verify(host, port, reference(esp), lambda good, msg: print("ATTEST: %s %s" % ("PASS" if good else "FAIL", msg)),
                ek_cas=load_cas(cas) if cas else None)
    print("ATTEST:", "verified" if ok else "NOT verified")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
