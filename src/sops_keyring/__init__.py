"""A keyring backend that stores secrets in sops-encrypted files.

Any key source sops supports (age, PGP, cloud KMS, Vault) can protect the file.
"""

__version__ = "0.1.0"
