import base64
import json
import os
import sqlite3
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def main():
    connection = sqlite3.connect("data/icourse.db")
    connection.row_factory = sqlite3.Row
    rows = connection.execute(
        "SELECT sub_id, course_id, sub_title, date, transcript FROM lectures "
        "WHERE course_id = ? AND date IN (?, ?) ORDER BY date",
        ("38883", "2026-11-25", "2026-12-02"),
    ).fetchall()
    connection.close()
    if {row["date"] for row in rows} != {"2026-11-25", "2026-12-02"}:
        raise RuntimeError("A requested lecture is missing from the saved database")
    if any(not (row["transcript"] or "").strip() for row in rows):
        raise RuntimeError("A requested lecture has no saved transcript")

    payload = json.dumps([dict(row) for row in rows], ensure_ascii=False).encode("utf-8")
    public_key = serialization.load_pem_public_key(
        os.environ["EXPORT_PUBLIC_KEY"].encode("ascii")
    )
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    associated_data = b"icourse-transcripts:38883:2026-11-25:2026-12-02:v1"
    ciphertext = AESGCM(key).encrypt(nonce, payload, associated_data)
    wrapped_key = public_key.encrypt(
        key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    envelope = {
        "version": 1,
        "wrapped_key": base64.b64encode(wrapped_key).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "associated_data": base64.b64encode(associated_data).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }
    output = Path("encrypted-transcript")
    output.mkdir(exist_ok=True)
    (output / "selected-lectures.encrypted.json").write_text(
        json.dumps(envelope), encoding="utf-8"
    )
    for row in rows:
        print(f"Exported lecture {row['sub_id']}, {row['date']}, {len(row['transcript'])} transcript characters")


if __name__ == "__main__":
    main()
