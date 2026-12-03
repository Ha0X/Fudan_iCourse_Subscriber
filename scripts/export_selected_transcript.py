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
    row = connection.execute(
        "SELECT sub_id, course_id, sub_title, date, transcript FROM lectures "
        "WHERE sub_id = ? AND course_id = ?",
        ("714716", "38883"),
    ).fetchone()
    connection.close()
    if row is None or not (row["transcript"] or "").strip():
        raise RuntimeError("The selected lecture has no saved transcript")

    payload = json.dumps(dict(row), ensure_ascii=False).encode("utf-8")
    public_key = serialization.load_pem_public_key(
        os.environ["EXPORT_PUBLIC_KEY"].encode("ascii")
    )
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    associated_data = b"icourse-transcript:38883:714716:v1"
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
    (output / "714716.encrypted.json").write_text(
        json.dumps(envelope), encoding="utf-8"
    )
    print(f"Exported lecture 714716, {len(row['transcript'])} transcript characters")


if __name__ == "__main__":
    main()
