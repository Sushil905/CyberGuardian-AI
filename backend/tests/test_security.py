import pytest

from app.core.security import hash_password, password_needs_rehash, verify_password


def test_passwords_are_bcrypt_hashed_and_verified():
    encoded = hash_password("correct-horse-battery")

    assert encoded.startswith("$2b$12$")
    assert verify_password("correct-horse-battery", encoded)
    assert not verify_password("incorrect-password", encoded)
    assert not password_needs_rehash(encoded)


def test_password_hashing_rejects_values_over_bcrypt_byte_limit():
    with pytest.raises(ValueError, match="72 UTF-8 bytes"):
        hash_password("é" * 37)


def test_password_verification_rejects_values_over_bcrypt_byte_limit():
    encoded = hash_password("correct-horse-battery")
    assert not verify_password("é" * 37, encoded)
