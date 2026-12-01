#!/usr/bin/env python3
"""
Secure Data Exchange (VERSI DOKUMEN .docx)
Pengiriman Rekapitulasi Suara dari TPS ke Panitia Pemilihan

Skema:
  TPS     : buat dokumen rekap (.docx) -> hash SHA-256 isi dokumen -> tanda tangan RSA
            ditulis di BAGIAN BAWAH dokumen -> file .docx dienkripsi AES-256 -> kirim.
  Panitia : dekripsi -> baca dokumen -> hitung ulang hash isi -> cek tanda tangan di
            bagian bawah dokumen. Kalau isi dokumen diubah sedikit saja (angka, atau
            huruf kecil jadi besar), verifikasi GAGAL dan dokumen ditolak.

Syarat:
  - File ini berdiri sendiri (tidak butuh file lain)
  - pip install cryptography python-docx
"""

import copy
import io
import json
import os
import re
import secrets
import sys
from datetime import datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import rsa
from docx import Document
from docx.oxml.ns import qn
from docx.shared import Pt
from docx.table import Table
from docx.text.paragraph import Paragraph


import base64
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
from datetime import datetime
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


# ---------------------------------------------------------------------------
# Fungsi dasar: kunci RSA, AES, SHA-256, tanda tangan, nonce, input
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))


KEY_DIR = os.path.join(BASE_DIR, "keys")


NONCE_FILE = os.path.join(BASE_DIR, "nonce_terpakai.json")


ID_REGEX = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def potong(teks: str, n: int = 56) -> str:
    return teks if len(teks) <= n else teks[:n] + "..."


def garis(char: str = "=", n: int = 68) -> None:
    print(char * n)


def judul(teks: str) -> None:
    print()
    garis()
    print(teks)
    garis()


def path_private(nama: str) -> str:
    return os.path.join(KEY_DIR, f"{nama}_private.pem")


def path_public(nama: str) -> str:
    return os.path.join(KEY_DIR, f"{nama}_public.pem")


def buat_dan_simpan_kunci(nama: str) -> None:
    """Buat pasangan kunci RSA-2048 lalu simpan sebagai file PEM."""
    os.makedirs(KEY_DIR, exist_ok=True)
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with open(path_private(nama), "wb") as f:
        f.write(
            priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    with open(path_public(nama), "wb") as f:
        f.write(
            priv.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )


def pastikan_kunci(nama: str) -> bool:
    """Buat kunci kalau belum ada. Return True jika baru dibuat."""
    if os.path.exists(path_private(nama)) and os.path.exists(path_public(nama)):
        return False
    buat_dan_simpan_kunci(nama)
    return True


def kunci_terdaftar(nama: str) -> bool:
    return os.path.exists(path_public(nama))


def muat_private(nama: str):
    with open(path_private(nama), "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def muat_public(nama: str):
    with open(path_public(nama), "rb") as f:
        return serialization.load_pem_public_key(f.read())


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def aes_enkripsi(plaintext: bytes, kunci: bytes):
    """AES-256-CBC dengan IV acak dan padding PKCS7. Return (iv, ciphertext)."""
    iv = os.urandom(16)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    enc = Cipher(algorithms.AES(kunci), modes.CBC(iv)).encryptor()
    return iv, enc.update(padded) + enc.finalize()


def aes_dekripsi(ciphertext: bytes, kunci: bytes, iv: bytes) -> bytes:
    dec = Cipher(algorithms.AES(kunci), modes.CBC(iv)).decryptor()
    padded = dec.update(ciphertext) + dec.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def tanda_tangan(private_key, digest: bytes) -> bytes:
    """Tanda tangani hash SHA-256 dengan RSA-PSS."""
    return private_key.sign(digest, PSS, utils.Prehashed(hashes.SHA256()))


def verifikasi_tanda_tangan(public_key, signature: bytes, digest: bytes) -> None:
    """Raise InvalidSignature jika tanda tangan tidak cocok."""
    public_key.verify(signature, digest, PSS, utils.Prehashed(hashes.SHA256()))


def rekap_contoh() -> dict:
    return {
        "id_tps": "TPS-001",
        "nama_tps": "TPS 001 Kelurahan Contoh",
        "alamat_tps": "Jl. Merdeka No. 10",
        "kelurahan_desa": "Contoh",
        "jumlah_dpt": 300,
        "suara_sah": 250,
        "suara_tidak_sah": 10,
        "perolehan_kandidat": {"1": 100, "2": 90, "3": 60},
    }


def validasi_rekap(rekap: dict):
    """Return None jika valid, atau string pesan kesalahan."""
    try:
        if not ID_REGEX.match(str(rekap["id_tps"])):
            return "ID TPS hanya boleh huruf, angka, '-' dan '_' (maks 32 karakter)"
        dpt = int(rekap["jumlah_dpt"])
        sah = int(rekap["suara_sah"])
        tidak_sah = int(rekap["suara_tidak_sah"])
        kandidat = {k: int(v) for k, v in rekap["perolehan_kandidat"].items()}
    except (KeyError, TypeError, ValueError, AttributeError):
        return "Format data rekap tidak lengkap atau tidak valid"

    if min([dpt, sah, tidak_sah] + list(kandidat.values())) < 0:
        return "Angka suara tidak boleh negatif"
    if sum(kandidat.values()) != sah:
        return (
            f"Total perolehan kandidat ({sum(kandidat.values())}) "
            f"tidak sama dengan Suara Sah ({sah})"
        )
    if sah + tidak_sah > dpt:
        return f"Suara sah + tidak sah ({sah + tidak_sah}) melebihi Jumlah DPT ({dpt})"
    return None


def tampilkan_rekap(rekap: dict) -> None:
    print(f"    ID TPS           : {rekap['id_tps']}")
    print(f"    Nama TPS         : {rekap['nama_tps']}")
    print(f"    Alamat TPS       : {rekap['alamat_tps']}")
    print(f"    Kelurahan/Desa   : {rekap['kelurahan_desa']}")
    print(f"    Jumlah DPT       : {rekap['jumlah_dpt']}")
    print(f"    Suara Sah        : {rekap['suara_sah']}")
    print(f"    Suara Tidak Sah  : {rekap['suara_tidak_sah']}")
    for k, v in rekap["perolehan_kandidat"].items():
        print(f"    Kandidat {k:<9}: {v}")


def muat_nonce() -> set:
    if not os.path.exists(NONCE_FILE):
        return set()
    try:
        with open(NONCE_FILE, "r", encoding="utf-8") as f:
            return set(json.load(f))
    except (ValueError, OSError):
        return set()


def simpan_nonce(daftar: set) -> None:
    with open(NONCE_FILE, "w", encoding="utf-8") as f:
        json.dump(sorted(daftar), f)


def reset_nonce() -> None:
    if os.path.exists(NONCE_FILE):
        os.remove(NONCE_FILE)


def input_teks(label: str, default: str) -> str:
    nilai = input(f"  {label} [{default}]: ").strip()
    return nilai or default


def input_angka(label: str, default: int) -> int:
    while True:
        nilai = input(f"  {label} [{default}]: ").strip()
        if not nilai:
            return default
        try:
            angka = int(nilai)
            if angka < 0:
                raise ValueError
            return angka
        except ValueError:
            print("    Masukkan bilangan bulat >= 0.")


def input_rekap() -> dict:
    print("  Tekan Enter untuk memakai nilai contoh dalam tanda [ ].")
    d = rekap_contoh()
    rekap = {
        "id_tps": input_teks("ID TPS", d["id_tps"]),
        "nama_tps": input_teks("Nama TPS", d["nama_tps"]),
        "alamat_tps": input_teks("Alamat TPS", d["alamat_tps"]),
        "kelurahan_desa": input_teks("Kelurahan/Desa", d["kelurahan_desa"]),
        "jumlah_dpt": input_angka("Jumlah DPT", d["jumlah_dpt"]),
        "suara_sah": input_angka("Suara Sah", d["suara_sah"]),
        "suara_tidak_sah": input_angka("Suara Tidak Sah", d["suara_tidak_sah"]),
    }
    n = input_angka("Jumlah kandidat", 3)
    contoh = list(d["perolehan_kandidat"].values())
    kandidat = {}
    for i in range(1, n + 1):
        default = contoh[i - 1] if i <= len(contoh) else 0
        kandidat[str(i)] = input_angka(f"Perolehan suara kandidat {i}", default)
    rekap["perolehan_kandidat"] = kandidat
    return rekap


def menu_kunci() -> None:
    judul("KUNCI: DAFTARKAN TPS / BUAT ULANG KUNCI")
    print("  Kunci panitia dibuat otomatis jika belum ada.")
    nama = input_teks("ID TPS yang didaftarkan", "TPS-001")
    if not ID_REGEX.match(nama):
        print("  ID hanya boleh huruf, angka, '-' dan '_'.")
        return
    if pastikan_kunci("panitia"):
        print("  Kunci panitia dibuat.")
    if kunci_terdaftar(nama):
        if input(f"  Kunci {nama} sudah ada. Buat ulang? (y/N): ").strip().lower() != "y":
            print("  Dibatalkan.")
            return
    buat_dan_simpan_kunci(nama)
    print(f"  Kunci {nama} dibuat di folder: {KEY_DIR}")


# ---------------------------------------------------------------------------
# Konfigurasi
# ---------------------------------------------------------------------------
DOK_DIR = os.path.join(BASE_DIR, "dokumen")      # dokumen rekap bertanda tangan (milik TPS)
KIRIM_DIR = os.path.join(BASE_DIR, "kirim")      # paket terenkripsi yang dikirim
TERIMA_DIR = os.path.join(BASE_DIR, "diterima")  # dokumen hasil dekripsi di sisi panitia

MARKER = "=== TANDA TANGAN DIGITAL ==="
LABEL_FIELD = [
    ("id_tps", "ID TPS"),
    ("nama_tps", "Nama TPS"),
    ("alamat_tps", "Alamat TPS"),
    ("kelurahan_desa", "Kelurahan/Desa"),
    ("jumlah_dpt", "Jumlah DPT"),
    ("suara_sah", "Suara Sah"),
    ("suara_tidak_sah", "Suara Tidak Sah"),
]
LABEL_WAKTU = "Waktu Rekap"
LABEL_NONCE = "Nonce Dokumen"


def label_kandidat(no) -> str:
    return f"Perolehan Kandidat {no}"


def rekap_demo() -> dict:
    """Data dummy untuk demo: Kandidat 1 yang benar = 200 suara."""
    return {
        "id_tps": "TPS-001",
        "nama_tps": "TPS 001 Kelurahan Contoh",
        "alamat_tps": "Jl. Merdeka No. 10",
        "kelurahan_desa": "Contoh",
        "jumlah_dpt": 600,
        "suara_sah": 480,
        "suara_tidak_sah": 20,
        "perolehan_kandidat": {"1": 200, "2": 180, "3": 100},
    }


# ---------------------------------------------------------------------------
# Membuat dan membaca dokumen Word
# ---------------------------------------------------------------------------
def _elemen(doc):
    """Iterasi isi dokumen sesuai urutan: paragraf dan tabel."""
    for child in doc.element.body.iterchildren():
        if child.tag == qn("w:p"):
            yield Paragraph(child, doc)
        elif child.tag == qn("w:tbl"):
            yield Table(child, doc)


def buat_dokumen_rekap(rekap: dict, nonce: str = None) -> Document:
    """Dokumen Word berisi judul dan tabel rekap. Nonce dan waktu ikut ditandatangani."""
    nonce = nonce or secrets.token_hex(8)
    doc = Document()
    doc.add_heading("REKAPITULASI HASIL PEMUNGUTAN SUARA", level=1)
    doc.add_paragraph("Dokumen rekapitulasi satu TPS untuk dikirim ke panitia pemilihan.")

    baris = [(label, str(rekap[key])) for key, label in LABEL_FIELD]
    baris += [(label_kandidat(k), str(v)) for k, v in rekap["perolehan_kandidat"].items()]
    baris += [
        (LABEL_WAKTU, datetime.now().isoformat(timespec="seconds")),
        (LABEL_NONCE, nonce),
    ]
    tabel = doc.add_table(rows=0, cols=2)
    tabel.style = "Table Grid"
    for label, nilai in baris:
        sel = tabel.add_row().cells
        sel[0].text = label
        sel[1].text = nilai
    return doc


def teks_isi(doc) -> str:
    """
    Teks isi dokumen (semua paragraf dan sel tabel SEBELUM blok tanda tangan).
    Inilah yang di-hash dan ditandatangani. Perubahan 1 karakter saja mengubah hasilnya.
    """
    baris = []
    for el in _elemen(doc):
        if isinstance(el, Paragraph):
            if el.text.strip() == MARKER:
                break
            baris.append(el.text)
        else:
            for row in el.rows:
                baris.append(" | ".join(c.text for c in row.cells))
    return "\n".join(baris)


def baca_blok(doc):
    """Baca blok tanda tangan di bagian bawah dokumen. None jika tidak ada."""
    ditemukan = False
    data = {}
    for el in _elemen(doc):
        if isinstance(el, Paragraph):
            if el.text.strip() == MARKER:
                ditemukan = True
                continue
            if ditemukan and ": " in el.text:
                k, v = el.text.split(": ", 1)
                data[k.strip()] = v.strip()
    return data if ditemukan else None


def baca_baris_tabel(doc) -> dict:
    """Isi tabel rekap sebagai dict {label: nilai}."""
    hasil = {}
    for el in _elemen(doc):
        if isinstance(el, Paragraph) and el.text.strip() == MARKER:
            break
        if isinstance(el, Table):
            for row in el.rows:
                if len(row.cells) >= 2:
                    hasil[row.cells[0].text] = row.cells[1].text
    return hasil


def rekap_dari_baris(baris: dict):
    """Ubah isi tabel menjadi dict rekap. Return (rekap, nonce) atau None."""
    try:
        rekap = {key: baris[label] for key, label in LABEL_FIELD}
        for k in ("jumlah_dpt", "suara_sah", "suara_tidak_sah"):
            rekap[k] = int(rekap[k])
        kandidat = {}
        for label, nilai in baris.items():
            m = re.fullmatch(r"Perolehan Kandidat (\d+)", label)
            if m:
                kandidat[m.group(1)] = int(nilai)
        rekap["perolehan_kandidat"] = kandidat
        return rekap, baris[LABEL_NONCE]
    except (KeyError, ValueError):
        return None


def tandatangani_dokumen(doc, private_key, id_penandatangan: str) -> bytes:
    """Hash isi dokumen, tanda tangani, lalu tulis tanda tangan di bagian bawah dokumen."""
    digest = sha256(teks_isi(doc).encode("utf-8"))
    ttd = tanda_tangan(private_key, digest)

    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(24)
    p.add_run(MARKER).bold = True
    for kunci, nilai in [
        ("Penandatangan", id_penandatangan),
        ("Algoritma", "SHA-256 + RSA-2048 PSS"),
        ("Hash SHA-256", digest.hex()),
        ("Tanda tangan", b64e(ttd)),
    ]:
        par = doc.add_paragraph(f"{kunci}: {nilai}")
        for run in par.runs:
            run.font.size = Pt(8)

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def buat_dokumen_bertanda_tangan(rekap: dict, private_key=None, id_penandatangan: str = None) -> bytes:
    id_penandatangan = id_penandatangan or rekap["id_tps"]
    if private_key is None:
        pastikan_kunci(id_penandatangan)
        private_key = muat_private(id_penandatangan)
    return tandatangani_dokumen(buat_dokumen_rekap(rekap), private_key, id_penandatangan)


# ---------------------------------------------------------------------------
# Simulasi manipulasi dokumen (seperti mengedit di Word)
# ---------------------------------------------------------------------------
def ubah_nilai_tabel(docx_bytes: bytes, label: str, nilai_baru: str, perbarui_hash: bool = False) -> bytes:
    """Ubah satu nilai di tabel rekap. Blok tanda tangan TIDAK disentuh (kecuali perbarui_hash)."""
    doc = Document(io.BytesIO(docx_bytes))
    ditemukan = False
    for el in _elemen(doc):
        if isinstance(el, Table):
            for row in el.rows:
                if row.cells[0].text == label:
                    row.cells[1].text = nilai_baru
                    ditemukan = True
    if not ditemukan:
        raise ValueError(f"Baris '{label}' tidak ditemukan di dokumen")
    if perbarui_hash:  # penyerang ikut mengganti hash di blok tanda tangan
        digest = sha256(teks_isi(doc).encode("utf-8"))
        for par in doc.paragraphs:
            if par.text.startswith("Hash SHA-256: "):
                par.text = f"Hash SHA-256: {digest.hex()}"
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Sisi pengirim: enkripsi dokumen
# ---------------------------------------------------------------------------
def kirim_dokumen(docx_bytes: bytes, nama_file: str) -> dict:
    """Enkripsi hybrid: file .docx -> AES-256-CBC, kunci AES -> RSA-OAEP (public key panitia)."""
    pastikan_kunci("panitia")
    pub_panitia = muat_public("panitia")
    kunci_aes = os.urandom(32)
    iv, ciphertext = aes_enkripsi(docx_bytes, kunci_aes)
    return {
        "nama_file": nama_file,
        "algoritma": {
            "enkripsi_file": "AES-256-CBC (PKCS7)",
            "enkripsi_kunci": "RSA-2048 OAEP (SHA-256)",
        },
        "kunci_aes_terenkripsi": b64e(pub_panitia.encrypt(kunci_aes, OAEP)),
        "iv": b64e(iv),
        "file_terenkripsi": b64e(ciphertext),
    }


def simpan_paket(paket: dict) -> str:
    os.makedirs(KIRIM_DIR, exist_ok=True)
    dasar = os.path.splitext(paket["nama_file"])[0]
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(KIRIM_DIR, f"paket_{dasar}_{stamp}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(paket, f, indent=2)
    return path


# ---------------------------------------------------------------------------
# Sisi penerima: dekripsi dan verifikasi dokumen
# ---------------------------------------------------------------------------
def terima_paket_docx(paket: dict, simpan: bool = True, tampil_data: bool = True):
    """Return (diterima: bool, rekap atau None)."""

    def ok(teks: str) -> None:
        print(f"  [OK]     {teks}")

    def tolak(teks: str):
        print(f"  [GAGAL]  {teks}")
        print("  >>> HASIL: DOKUMEN DITOLAK")
        return False, None

    # Struktur paket
    try:
        nama_file = os.path.basename(str(paket["nama_file"]))
        kunci_terbungkus = b64d(paket["kunci_aes_terenkripsi"])
        iv = b64d(paket["iv"])
        ciphertext = b64d(paket["file_terenkripsi"])
    except (KeyError, TypeError, ValueError):
        return tolak("Struktur paket rusak atau tidak lengkap")

    # 1. Buka kunci AES
    try:
        kunci_aes = muat_private("panitia").decrypt(kunci_terbungkus, OAEP)
    except FileNotFoundError:
        return tolak("Kunci panitia tidak ditemukan di folder keys")
    except ValueError:
        return tolak("Kunci AES tidak dapat dibuka dengan private key panitia")
    ok("Kunci AES berhasil dibuka (RSA-OAEP, private key panitia)")

    # 2. Dekripsi file
    try:
        docx_bytes = aes_dekripsi(ciphertext, kunci_aes, iv)
    except ValueError:
        return tolak("Dekripsi AES gagal: file terenkripsi rusak atau dimanipulasi")
    ok(f"File berhasil didekripsi AES-256-CBC ({len(docx_bytes)} byte)")

    if simpan:
        os.makedirs(TERIMA_DIR, exist_ok=True)
        aman = re.sub(r"[^A-Za-z0-9_.-]", "_", nama_file) or "dokumen.docx"
        if not aman.lower().endswith(".docx"):
            aman += ".docx"
        path = os.path.join(TERIMA_DIR, aman)
        with open(path, "wb") as f:
            f.write(docx_bytes)
        ok(f"Dokumen disimpan di: {path}")

    # 3. Buka sebagai dokumen Word
    try:
        doc = Document(io.BytesIO(docx_bytes))
    except Exception:
        return tolak("Hasil dekripsi bukan dokumen Word yang valid (file rusak/dimanipulasi)")

    # 4. Blok tanda tangan di bagian bawah dokumen
    blok = baca_blok(doc)
    if blok is None:
        return tolak("Dokumen tidak memiliki blok tanda tangan digital")
    try:
        id_tps = blok["Penandatangan"]
        hash_dokumen = blok["Hash SHA-256"]
        ttd = b64d(blok["Tanda tangan"])
    except (KeyError, ValueError):
        return tolak("Blok tanda tangan tidak lengkap atau rusak")
    ok(f"Blok tanda tangan ditemukan, penandatangan: {id_tps}")

    # 5. Penandatangan harus terdaftar
    if not ID_REGEX.match(id_tps) or not kunci_terdaftar(id_tps):
        return tolak(f"{id_tps} tidak terdaftar: public key tidak ditemukan")
    ok(f"{id_tps} terdaftar, public key ditemukan")
    pub_tps = muat_public(id_tps)

    # 6. Integritas: hash isi dokumen dihitung ulang
    digest = sha256(teks_isi(doc).encode("utf-8"))
    if digest.hex() != hash_dokumen.lower():
        print(f"           hash di dokumen : {potong(hash_dokumen, 64)}")
        print(f"           hash dihitung   : {digest.hex()}")
        return tolak("Hash SHA-256 tidak cocok: isi dokumen telah diubah")
    ok(f"Hash SHA-256 isi dokumen cocok ({potong(digest.hex(), 24)})")

    # 7. Keaslian: verifikasi tanda tangan
    try:
        verifikasi_tanda_tangan(pub_tps, ttd, digest)
    except InvalidSignature:
        return tolak(f"Tanda tangan digital TIDAK valid: bukan dari {id_tps} yang berwenang")
    ok(f"Tanda tangan digital valid, terbukti dari {id_tps}")

    # 8. Isi dokumen konsisten
    hasil = rekap_dari_baris(baca_baris_tabel(doc))
    if hasil is None:
        return tolak("Isi tabel rekap tidak dapat dibaca")
    rekap, nonce = hasil
    if rekap["id_tps"] != id_tps:
        return tolak("ID TPS di tabel tidak sama dengan penandatangan")
    kesalahan = validasi_rekap(rekap)
    if kesalahan:
        return tolak(f"Data tidak konsisten: {kesalahan}")
    ok("Isi dokumen konsisten (total kandidat = suara sah, suara <= DPT)")

    # 9. Anti replay
    terpakai = muat_nonce()
    if nonce in terpakai:
        return tolak("Nonce sudah pernah dipakai: terdeteksi replay (dokumen lama dikirim ulang)")
    terpakai.add(nonce)
    simpan_nonce(terpakai)
    ok("Nonce baru, bukan replay")

    print("  >>> HASIL: DOKUMEN VALID, REKAP DITERIMA")
    if tampil_data:
        print("  Isi rekapitulasi:")
        tampilkan_rekap(rekap)
    return True, rekap


# ---------------------------------------------------------------------------
# Demo otomatis
# ---------------------------------------------------------------------------
def demo() -> None:
    reset_nonce()
    pastikan_kunci("panitia")
    pastikan_kunci("TPS-001")
    rekap = rekap_demo()
    hasil = []

    def skenario(no, nama, harap, paket, ket=None):
        judul(f"SKENARIO {no}: {nama}")
        if ket:
            print(f"  {ket}")
        diterima, _ = terima_paket_docx(paket, simpan=False, tampil_data=(no == 1))
        hasil.append((no, nama, harap, diterima))

    asli = buat_dokumen_bertanda_tangan(rekap)

    # 1. Normal
    p1 = kirim_dokumen(asli, "rekap_TPS-001.docx")
    skenario(1, "Dokumen asli dikirim normal", True, p1)

    # 2. Angka diubah 200 -> 250
    d2 = ubah_nilai_tabel(asli, label_kandidat(1), "250")
    skenario(
        2, "Suara Kandidat 1 diubah dari 200 menjadi 250", False,
        kirim_dokumen(d2, "rekap_diubah.docx"),
        "Dokumen sah diedit setelah ditandatangani, tanda tangan di bawah dokumen tidak diubah.",
    )

    # 3. Huruf kecil/besar
    d3 = ubah_nilai_tabel(asli, "Kelurahan/Desa", "CONTOH")
    skenario(
        3, "Huruf diubah: 'Contoh' menjadi 'CONTOH'", False,
        kirim_dokumen(d3, "rekap_huruf.docx"),
        "Perubahan sekecil huruf besar/kecil pun membuat hash berbeda.",
    )

    # 4. Angka diubah + hash di dokumen ikut diganti
    d4 = ubah_nilai_tabel(asli, label_kandidat(1), "250", perbarui_hash=True)
    skenario(
        4, "Angka diubah dan hash di dokumen ikut diganti", False,
        kirim_dokumen(d4, "rekap_hash_diganti.docx"),
        "Hash cocok dengan isi baru, tetapi tanda tangan masih milik dokumen asli.",
    )

    # 5. Penyerang menandatangani dengan kunci sendiri
    kunci_penyerang = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rekap_palsu = copy.deepcopy(rekap)
    rekap_palsu["perolehan_kandidat"] = {"1": 250, "2": 130, "3": 100}
    d5 = buat_dokumen_bertanda_tangan(rekap_palsu, kunci_penyerang, "TPS-001")
    skenario(
        5, "Penyerang membuat dokumen baru, mengaku TPS-001", False,
        kirim_dokumen(d5, "rekap_palsu.docx"),
        "Dokumen utuh dan hash cocok, tetapi ditandatangani dengan kunci penyerang.",
    )

    # 6. Replay
    skenario(
        6, "Replay: dokumen skenario 1 dikirim ulang", False, copy.deepcopy(p1),
        "Penyerang menyadap paket sah lalu mengirimkannya lagi.",
    )

    # 7. File terenkripsi diubah saat transit
    p7 = kirim_dokumen(asli, "rekap_transit.docx")
    ct = bytearray(b64d(p7["file_terenkripsi"]))
    ct[0] ^= 0x01
    p7["file_terenkripsi"] = b64e(bytes(ct))
    skenario(7, "File terenkripsi diubah di tengah jalan", False, p7, "Satu bit ciphertext diubah.")

    # 8. TPS tidak terdaftar
    rekap_x = copy.deepcopy(rekap_palsu)
    rekap_x["id_tps"] = "TPS-999"
    d8 = buat_dokumen_bertanda_tangan(rekap_x, kunci_penyerang, "TPS-999")
    skenario(8, "Pengirim tidak terdaftar (TPS-999)", False, kirim_dokumen(d8, "rekap_x.docx"))

    # Ringkasan
    judul("RINGKASAN DEMO")
    print(f"  {'No':<3} {'Skenario':<58} {'Hasil':<10} {'Sesuai'}")
    semua = True
    for no, nama, harap, aktual in hasil:
        sesuai = harap == aktual
        semua &= sesuai
        print(f"  {no:<3} {potong(nama, 56):<58} {'DITERIMA' if aktual else 'DITOLAK':<10} {'YA' if sesuai else 'TIDAK'}")
    print()
    print("  Semua skenario berjalan sesuai harapan." if semua
          else "  Ada skenario yang tidak sesuai harapan, periksa kode.")
    reset_nonce()


# ---------------------------------------------------------------------------
# Antarmuka terminal
# ---------------------------------------------------------------------------
def pilih_file(folder: str, ekstensi: str, petunjuk: str):
    os.makedirs(folder, exist_ok=True)
    daftar = sorted(f for f in os.listdir(folder) if f.endswith(ekstensi))
    if not daftar:
        print(f"  Belum ada file {ekstensi} di folder '{os.path.basename(folder)}'.")
        return None
    for i, nama in enumerate(daftar, 1):
        print(f"  {i}. {nama}")
    pilihan = input(f"  {petunjuk}: ").strip()
    if not pilihan.isdigit() or not (1 <= int(pilihan) <= len(daftar)):
        print("  Pilihan tidak valid.")
        return None
    return os.path.join(folder, daftar[int(pilihan) - 1])


def menu_buat() -> None:
    judul("TPS: BUAT DOKUMEN REKAP DAN TANDA TANGANI")
    rekap = input_rekap()
    kesalahan = validasi_rekap(rekap)
    if kesalahan:
        print(f"\n  Data tidak valid: {kesalahan}")
        return
    print()
    docx_bytes = buat_dokumen_bertanda_tangan(rekap)
    blok = baca_blok(Document(io.BytesIO(docx_bytes)))
    os.makedirs(DOK_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(DOK_DIR, f"rekap_{rekap['id_tps']}_{stamp}.docx")
    with open(path, "wb") as f:
        f.write(docx_bytes)
    print("  [1] Dokumen Word dibuat dari data rekap")
    print(f"  [2] Hash SHA-256 isi dokumen : {blok['Hash SHA-256']}")
    print(f"  [3] Tanda tangan RSA-PSS     : {potong(blok['Tanda tangan'])}")
    print(f"      (dengan private key {blok['Penandatangan']}, ditulis di bagian bawah dokumen)")
    print(f"\n  Dokumen disimpan di: {path}")
    print("  Buka di Word untuk melihat tanda tangan di bagian bawah.")
    print("  Kalau mau menguji manipulasi, ubah angka di tabel, simpan, lalu kirim lewat menu 2.")


def menu_kirim() -> None:
    judul("TPS: ENKRIPSI DAN KIRIM DOKUMEN")
    path = pilih_file(DOK_DIR, ".docx", "Pilih nomor dokumen yang akan dikirim")
    if not path:
        return
    with open(path, "rb") as f:
        docx_bytes = f.read()
    paket = kirim_dokumen(docx_bytes, os.path.basename(path))
    hasil = simpan_paket(paket)
    print(f"\n  [1] File .docx dienkripsi AES-256-CBC ({len(docx_bytes)} byte)")
    print("  [2] Kunci AES dibungkus RSA-OAEP dengan public key panitia")
    print(f"\n  Paket terenkripsi disimpan di: {hasil}")


def menu_terima() -> None:
    judul("PANITIA: TERIMA DAN VERIFIKASI DOKUMEN")
    path = pilih_file(KIRIM_DIR, ".json", "Pilih nomor paket")
    if not path:
        return
    try:
        with open(path, "r", encoding="utf-8") as f:
            paket = json.load(f)
    except (ValueError, OSError):
        print("  File paket tidak dapat dibaca.")
        return
    print()
    terima_paket_docx(paket)


def menu_simulasi_ubah() -> None:
    judul("SIMULASI: UBAH ISI DOKUMEN LALU KIRIM")
    path = pilih_file(DOK_DIR, ".docx", "Pilih nomor dokumen asli")
    if not path:
        return
    with open(path, "rb") as f:
        asli = f.read()
    baris = baca_baris_tabel(Document(io.BytesIO(asli)))
    label = input("  Baris yang diubah [Perolehan Kandidat 1]: ").strip() or label_kandidat(1)
    if label not in baris:
        print(f"  Baris '{label}' tidak ada. Pilihan: {', '.join(baris)}")
        return
    lama = baris[label]
    default = str(int(lama) + 50) if lama.isdigit() else lama.upper()
    baru = input(f"  Nilai lama '{lama}', nilai baru [{default}]: ").strip() or default
    diubah = ubah_nilai_tabel(asli, label, baru)

    dasar = os.path.splitext(os.path.basename(path))[0]
    path_diubah = os.path.join(DOK_DIR, f"{dasar}_DIUBAH.docx")
    with open(path_diubah, "wb") as f:
        f.write(diubah)
    print(f"\n  '{label}': {lama} -> {baru} (tanda tangan di bawah dokumen tidak diubah)")
    print(f"  Dokumen yang diubah disimpan: {path_diubah}")

    paket = kirim_dokumen(diubah, os.path.basename(path_diubah))
    print(f"  Paket dikirim: {simpan_paket(paket)}\n")
    print("  --- Sisi panitia ---")
    terima_paket_docx(paket)


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

    while True:
        judul("SECURE DATA EXCHANGE (DOKUMEN DOCX): REKAP SUARA TPS\n AES-256 | SHA-256 | Tanda Tangan Digital RSA")
        print("  1. TPS    : buat dokumen rekap (.docx) dan tanda tangani")
        print("  2. TPS    : enkripsi dan kirim dokumen")
        print("  3. Panitia: terima, dekripsi, dan verifikasi dokumen")
        print("  4. Simulasi: ubah isi dokumen (misal 200 jadi 250) lalu kirim")
        print("  5. Demo otomatis 8 skenario")
        print("  6. Daftarkan TPS / buat ulang kunci RSA")
        print("  0. Keluar")
        pilih = input("\n  Pilih menu: ").strip()
        if pilih == "1":
            menu_buat()
        elif pilih == "2":
            menu_kirim()
        elif pilih == "3":
            menu_terima()
        elif pilih == "4":
            menu_simulasi_ubah()
        elif pilih == "5":
            demo()
        elif pilih == "6":
            menu_kunci()
        elif pilih == "0":
            print("  Selesai.")
            break
        else:
            print("  Menu tidak dikenal.")


if __name__ == "__main__":
    main()