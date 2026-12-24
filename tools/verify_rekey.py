#!/usr/bin/env python3
"""Independent verifier for the boot + top-level vbmeta partial rekey.

This intentionally does NOT call avbctl: it parses AVB, checks the SHA-256 /
RSA-PKCS#1 v1.5 signatures, checks the boot hash descriptor, and compares the
chain descriptors before/after the rekey.
"""
from __future__ import annotations

import argparse
import hashlib
import pathlib
import struct
import sys

from Crypto.Hash import SHA256, SHA512
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15

HEADER_SIZE = 256
FOOTER_SIZE = 64
BLOCK_SIZE = 4096
DHTB_OFFSET = 0xFFE00
DHTB_SIZE = 0x100000
ALGS = {
    1: ("SHA256_RSA2048", 2048, 32, 256),
    2: ("SHA256_RSA4096", 4096, 32, 512),
    3: ("SHA256_RSA8192", 8192, 32, 1024),
    4: ("SHA512_RSA2048", 2048, 64, 256),
    5: ("SHA512_RSA4096", 4096, 64, 512),
    6: ("SHA512_RSA8192", 8192, 64, 1024),
}


class VerificationError(Exception):
    pass


def check(cond: bool, message: str) -> None:
    if not cond:
        raise VerificationError(message)


def u32(blob: bytes, off: int) -> int:
    return struct.unpack_from(">I", blob, off)[0]


def u64(blob: bytes, off: int) -> int:
    return struct.unpack_from(">Q", blob, off)[0]


def read_file(path: pathlib.Path) -> bytes:
    return path.read_bytes()


def rsa_from_avb_blob(blob: bytes) -> RSA.RsaKey:
    check(len(blob) >= 8, "AVB public key blob is too short")
    bits = u32(blob, 0)
    n0inv = u32(blob, 4)
    check(bits % 8 == 0, f"invalid RSA key size in AVB blob: {bits}")
    nbytes = bits // 8
    check(len(blob) == 8 + 2 * nbytes, "AVB public key blob has unexpected length")
    n = int.from_bytes(blob[8 : 8 + nbytes], "big")
    rr = int.from_bytes(blob[8 + nbytes : 8 + 2 * nbytes], "big")
    check(n.bit_length() >= bits - 1, "AVB RSA modulus has wrong size")
    check((n * n0inv) & 0xFFFFFFFF == 0xFFFFFFFF, "AVB RSA n0inv check failed")
    check(pow(2, 2 * bits, n) == rr, "AVB RSA Montgomery rr check failed")
    return RSA.construct((n, 65537))


def parse_descriptors(blob: bytes, start: int, size: int) -> list[dict]:
    check(0 <= start <= len(blob) - size, "descriptor block is out of bounds")
    out: list[dict] = []
    off = 0
    while off < size:
        check(off + 16 <= size, f"truncated descriptor header at offset {off}")
        tag = u64(blob, start + off)
        nbf = u64(blob, start + off + 8)
        check(nbf % 8 == 0, f"descriptor length is not 8-byte aligned: {nbf}")
        check(off + 16 + nbf <= size, f"descriptor at offset {off} overruns descriptor block")
        fixed = blob[start + off + 16 : start + off + 16 + nbf]
        if tag == 0:  # property descriptor
            ks = u64(fixed, 0)
            vs = u64(fixed, 8)
            check(16 + ks + 1 + vs + 1 <= len(fixed), "malformed property descriptor")
            key = fixed[16 : 16 + ks].decode("utf-8")
            value = fixed[16 + ks + 1 : 16 + ks + 1 + vs].decode("utf-8")
            out.append({"tag": 0, "key": key, "value": value})
        elif tag == 2:  # hash descriptor (pie layout: 116-byte fixed part)
            image_size = u64(fixed, 0)
            algorithm = fixed[8:40].rstrip(b"\x00").decode("ascii")
            nlen = u32(fixed, 40)
            slen = u32(fixed, 44)
            dlen = u32(fixed, 48)
            payload = 116
            check(payload + nlen + slen + dlen <= len(fixed), "malformed hash descriptor")
            out.append(
                {
                    "tag": 2,
                    "image_size": image_size,
                    "algorithm": algorithm,
                    "name": fixed[payload : payload + nlen].decode("ascii"),
                    "salt": fixed[payload + nlen : payload + nlen + slen],
                    "digest": fixed[payload + nlen + slen : payload + nlen + slen + dlen],
                }
            )
        elif tag == 4:  # chain partition descriptor (pie layout: 76-byte fixed part)
            rloc = u32(fixed, 0)
            nlen = u32(fixed, 4)
            pklen = u32(fixed, 8)
            payload = 76
            check(payload + nlen + pklen <= len(fixed), "malformed chain descriptor")
            out.append(
                {
                    "tag": 4,
                    "name": fixed[payload : payload + nlen].decode("ascii"),
                    "rollback": rloc,
                    "pubkey": fixed[payload + nlen : payload + nlen + pklen],
                }
            )
        else:
            out.append({"tag": tag, "raw_len": nbf})
        off += 16 + nbf
    check(off == size, "descriptor block size mismatch")
    return out


def parse_vbmeta(blob: bytes) -> dict:
    check(len(blob) >= HEADER_SIZE, "vbmeta image is shorter than the AVB header")
    check(blob[:4] == b"AVB0", "missing AVB0 magic")
    alg_type = u32(blob, 28)
    check(alg_type in ALGS, f"unsupported AVB algorithm type {alg_type}")
    alg_name, rsa_bits, hash_len, sig_len = ALGS[alg_type]
    auth_size = u64(blob, 12)
    aux_size = u64(blob, 20)
    desc_off = u64(blob, 96)
    desc_size = u64(blob, 104)
    check(HEADER_SIZE + auth_size + aux_size <= len(blob), "vbmeta blocks exceed image size")
    aux_start = HEADER_SIZE + auth_size
    desc_start = aux_start + desc_off
    pub_off = u64(blob, 64)
    pub_len = u64(blob, 72)
    check(pub_off + pub_len <= aux_size, "embedded public key exceeds auxiliary block")
    embedded_pubkey = blob[aux_start + pub_off : aux_start + pub_off + pub_len]
    check(len(embedded_pubkey) == 8 + 2 * (rsa_bits // 8), "embedded public key size mismatch")
    return {
        "alg_type": alg_type,
        "alg_name": alg_name,
        "rsa_bits": rsa_bits,
        "hash_len": hash_len,
        "sig_len": sig_len,
        "auth_size": auth_size,
        "aux_size": aux_size,
        "aux_start": aux_start,
        "desc_off": desc_off,
        "desc_size": desc_size,
        "descriptors": parse_descriptors(blob, desc_start, desc_size),
        "embedded_pubkey": embedded_pubkey,
        "rollback_index": u64(blob, 112),
        "flags": u32(blob, 120),
        "rollback_index_location": u32(blob, 124),
    }


def verify_vbmeta_signature(blob: bytes, info: dict, expected_pubkey_blob: bytes, label: str) -> None:
    check(
        info["embedded_pubkey"] == expected_pubkey_blob,
        f"{label}: embedded AVB public key does not match the expected key",
    )
    check(info["alg_name"].startswith("SHA"), f"{label}: unexpected algorithm {info['alg_name']}")
    hash_cls = SHA256 if info["hash_len"] == 32 else SHA512
    header = blob[:HEADER_SIZE]
    aux = blob[info["aux_start"] : info["aux_start"] + info["aux_size"]]
    signed_data = header + aux
    digest_obj = hash_cls.new(signed_data)
    stored_hash = blob[HEADER_SIZE : HEADER_SIZE + info["hash_len"]]
    check(stored_hash == digest_obj.digest(), f"{label}: stored AVB hash does not match header+aux data")
    sig_start = HEADER_SIZE + info["hash_len"]
    sig = blob[sig_start : sig_start + info["sig_len"]]
    check(len(sig) == info["sig_len"], f"{label}: truncated AVB signature")
    try:
        pkcs1_15.new(rsa_from_avb_blob(expected_pubkey_blob)).verify(digest_obj, sig)
    except (ValueError, TypeError) as exc:
        raise VerificationError(f"{label}: RSA signature verification failed") from exc
    print(f"[OK] {label}: AVB SHA hash and RSA signature verify with the expected public key")


def boot_footer(img: bytes) -> dict:
    check(len(img) >= FOOTER_SIZE + BLOCK_SIZE, "boot image is too small")
    footer = img[-FOOTER_SIZE:]
    check(footer[:4] == b"AVBf", "boot image has no AVB footer")
    info = {
        "version_major": u32(footer, 4),
        "version_minor": u32(footer, 8),
        "original_image_size": u64(footer, 12),
        "vbmeta_offset": u64(footer, 20),
        "vbmeta_size": u64(footer, 28),
    }
    check(info["vbmeta_offset"] + info["vbmeta_size"] <= len(img), "boot vbmeta exceeds image size")
    check(info["vbmeta_offset"] % BLOCK_SIZE == 0, "boot vbmeta offset is not block aligned")
    return info


def boot_vbmeta_bytes(img: bytes, footer: dict) -> bytes:
    return img[footer["vbmeta_offset"] : footer["vbmeta_offset"] + footer["vbmeta_size"]]


def props_map(descriptors: list[dict]) -> dict[str, str]:
    return {d["key"]: d["value"] for d in descriptors if d["tag"] == 0}


def verify_boot(signed_path: pathlib.Path, source_path: pathlib.Path | None, config_dir: pathlib.Path) -> None:
    img = read_file(signed_path)
    cfg = read_file(config_dir / "rsa4096_boot_pub.bin")
    footer = boot_footer(img)
    vb = boot_vbmeta_bytes(img, footer)
    info = parse_vbmeta(vb)
    descs = info["descriptors"]
    hash_descs = [d for d in descs if d["tag"] == 2]
    check(len(hash_descs) == 1, "boot vbmeta must contain exactly one hash descriptor")
    hd = hash_descs[0]
    check(hd["name"] == "boot", f"boot hash descriptor names unexpected partition {hd['name']!r}")
    check(hd["algorithm"] == "sha256", f"unexpected boot hash algorithm {hd['algorithm']!r}")
    check(len(hd["salt"]) == 32 and len(hd["digest"]) == 32, "unexpected boot hash salt/digest length")
    check(hd["image_size"] <= len(img), "boot hash descriptor image_size exceeds file")
    check(
        footer["original_image_size"] == hd["image_size"],
        "boot footer original_image_size does not equal hash descriptor image_size",
    )
    check(footer["vbmeta_offset"] == (hd["image_size"] + BLOCK_SIZE - 1) // BLOCK_SIZE * BLOCK_SIZE, "boot vbmeta is not placed directly after padded image data")
    computed = hashlib.sha256(hd["salt"] + img[: hd["image_size"]]).digest()
    check(computed == hd["digest"], "boot data hash does not match the hash descriptor digest")
    print(f"[OK] boot: hash descriptor covers {hd['image_size']} bytes and matches SHA-256(salt || data)")
    check(info["rollback_index"] == 0 and info["flags"] == 0, "unexpected boot vbmeta rollback index or flags")
    verify_vbmeta_signature(vb, info, cfg, "boot")
    props = props_map(descs)
    check(len(props) >= 1, "boot vbmeta has no AVB properties")
    print("[OK] boot: properties = " + ", ".join(f"{k}={v}" for k, v in props.items()))
    if source_path is not None:
        src = read_file(source_path)
        check(src[-FOOTER_SIZE:][:4] == b"AVBf", "source boot image has no AVB footer")
        src_footer = boot_footer(src)
        src_vb = boot_vbmeta_bytes(src, src_footer)
        src_info = parse_vbmeta(src_vb)
        src_props = props_map(src_info["descriptors"])
        check(props == src_props, "signed boot properties differ from the source (Magisk-patched) boot")
        check(len(img) == len(src), "signed boot file size differs from the source image")
        data_len = src_footer["original_image_size"]
        check(data_len <= len(img), "source boot footer original_image_size is invalid")
        check(img[:data_len] == src[:data_len], "signed boot changed payload bytes before the AVB footer")
        print(f"[OK] boot: {data_len} source payload bytes preserved byte-for-byte; all {len(src)} bytes of partition geometry preserved")
        check(src_info["embedded_pubkey"] != cfg, "source boot was already signed with the repo boot key (unexpected for this task)")


def verify_vbmeta(signed_path: pathlib.Path, original_path: pathlib.Path, config_dir: pathlib.Path) -> None:
    signed = read_file(signed_path)
    original = read_file(original_path)
    cfg_vbmeta = read_file(config_dir / "rsa4096_vbmeta_pub.bin")
    cfg_boot = read_file(config_dir / "rsa4096_boot_pub.bin")
    check(len(signed) == DHTB_SIZE, f"signed vbmeta must be exactly {DHTB_SIZE} bytes, got {len(signed)}")
    check(signed[0:4] == b"AVB0", "signed vbmeta does not start with AVB0")
    s_info = parse_vbmeta(signed)
    o_info = parse_vbmeta(original)
    check(o_info["embedded_pubkey"] != cfg_vbmeta, "original vbmeta is already signed with the repo vbmeta key")
    verify_vbmeta_signature(signed, s_info, cfg_vbmeta, "top-level vbmeta")
    check(s_info["alg_name"] == "SHA256_RSA4096", f"unexpected top-level algorithm {s_info['alg_name']}")
    check(s_info["rollback_index"] == o_info["rollback_index"] == 0, "top-level rollback index changed")
    check(s_info["flags"] == o_info["flags"], "top-level vbmeta flags changed")
    check(s_info["rollback_index_location"] == o_info["rollback_index_location"], "top-level rollback index location changed")

    s_chains = [d for d in s_info["descriptors"] if d["tag"] == 4]
    o_chains = [d for d in o_info["descriptors"] if d["tag"] == 4]
    check(len(s_chains) == len(o_chains) and len(s_chains) > 0, "chain descriptor count changed")
    check([d["name"] for d in s_chains] == [d["name"] for d in o_chains], "chain partition order or names changed")
    boot_changed = 0
    unchanged = 0
    for s, o in zip(s_chains, o_chains):
        check(s["rollback"] == o["rollback"], f"rollback index location changed for {s['name']}")
        if s["name"] == "boot":
            check(s["pubkey"] == cfg_boot, "boot chain descriptor was not replaced with the repo boot public key")
            check(o["pubkey"] != cfg_boot, "original boot chain descriptor already used the repo boot key")
            check(s["pubkey"] != o["pubkey"], "boot chain public key did not change")
            boot_changed += 1
        else:
            check(s["pubkey"] == o["pubkey"], f"non-boot chain public key changed for {s['name']}")
            unchanged += 1
    check(boot_changed == 1, "expected exactly one boot chain descriptor to be rekeyed")
    print(f"[OK] top-level vbmeta: {boot_changed} boot chain descriptor rekeyed to repo boot key; {unchanged} other chain public keys unchanged")

    # DHTB wrapper: hash over the 0x5000-byte signed AVB image, footer at 0xFFE00.
    stored_hash = signed[DHTB_OFFSET + 8 : DHTB_OFFSET + 40]
    # The DHTB "padding size" field is stored little-endian (0x5000 = 20480 bytes).
    padding = int.from_bytes(signed[DHTB_OFFSET + 0x30 : DHTB_OFFSET + 0x34], "little")
    check(padding == 0x5000, f"unexpected DHTB padding field 0x{padding:x}")
    check(hashlib.sha256(signed[:padding]).digest() == stored_hash, "DHTB footer SHA-256 does not match the signed AVB image")
    check(signed[padding:DHTB_OFFSET] == b"\x00" * (DHTB_OFFSET - padding), "vbmeta padding / gap is not zero-filled")
    check(signed[DHTB_OFFSET : DHTB_OFFSET + 8] == b"DHTB\x01\x00\x00\x00", "unexpected DHTB footer magic/version")
    check(signed[DHTB_OFFSET + 0x28 : DHTB_OFFSET + 0x30] == b"\x00" * 8, "unexpected DHTB marker bytes")
    check(signed[-1:] == b"\x00", "last byte of vbmeta partition image must be zero")
    print("[OK] top-level vbmeta: DHTB wrapper, padding 0x5000, SHA-256 and fixed 1 MiB geometry verified")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--boot-signed", required=True, type=pathlib.Path)
    ap.add_argument("--boot-source", type=pathlib.Path, help="Magisk-patched source boot for payload/property comparison")
    ap.add_argument("--vbmeta-signed", required=True, type=pathlib.Path)
    ap.add_argument("--vbmeta-original", required=True, type=pathlib.Path)
    ap.add_argument("--config-dir", required=True, type=pathlib.Path)
    args = ap.parse_args()
    try:
        verify_boot(args.boot_signed, args.boot_source, args.config_dir)
        verify_vbmeta(args.vbmeta_signed, args.vbmeta_original, args.config_dir)
    except VerificationError as exc:
        print(f"VERIFICATION FAILED: {exc}", file=sys.stderr)
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
