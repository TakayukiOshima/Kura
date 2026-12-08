"""遠隔証明の検証者（SR-07）。Kura の証明のエージェント（servers/attest、TCP の 7700 番）に問い合わせ、次を確かめる：

  1. AK が EK と同じ TPM にあること：EK（RSA 2048）に宛てて AK の名前で MakeCredential した資格情報を、エージェントが
     ActivateCredential で開けること（別の名前で作った資格情報は TPM が開かないことも）
  2. Quote：検証者の nonce（毎回新しい乱数）が入り、AK の ECDSA（P-256・SHA-256）の署名が正しく、署名者が AK（保証階層の主鍵の
     qualified name）であること
  3. イベントログ：再生した PCR の値の SHA-256 が Quote の pcrDigest と一致すること（ログは Quote で裏付けられる）
  4. ログの中身が期待どおり：PCR 9 にカーネル・initrd・署名ファイルの SHA-256、PCR 4 にブートローダの Authenticode のハッシュ、
     PCR 8 にブートローダの終わり、PCR 7 に Secure Boot の状態（変数 SecureBoot）

使い方：python3 tools/attest.py [ホスト] [ポート] [ESP のディレクトリ]（参照値を ESP のファイルから計算する）
EK の公開鍵の信頼（EK 証明書・製造者の CA、または初回に登録した EK）の判断はこの道具の外：ここでは EK の公開鍵を表示するだけ。
"""
import hashlib, hmac, os, socket, struct, sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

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
    return {"kernel": hashlib.sha256(rd("kura/kernel.elf")).digest(), "initrd": hashlib.sha256(rd("kura/initrd.img")).digest(),
            "sig": hashlib.sha256(rd("kura/boot.sig")).digest(), "loader": authenticode(rd("EFI/BOOT/BOOTX64.EFI"))}


def verify(host, port, ref, report, secure_boot=None, negative=True):
    """エージェントに問い合わせて確かめる。report(ok, msg) を検査ごとに呼ぶ。全部よければ True。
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
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 17700
    esp = sys.argv[3] if len(sys.argv) > 3 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build", "esp")
    ok = verify(host, port, reference(esp), lambda good, msg: print("ATTEST: %s %s" % ("PASS" if good else "FAIL", msg)))
    print("ATTEST:", "verified" if ok else "NOT verified")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
