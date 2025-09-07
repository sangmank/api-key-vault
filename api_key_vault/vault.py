"""Core vault management functionality using age encryption."""

import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional


class VaultError(Exception):
    """Base exception for vault operations."""

    pass


class KeyGenerationError(VaultError):
    """Raised when key generation fails."""

    pass


class EncryptionError(VaultError):
    """Raised when encryption operations fail."""

    pass


class DecryptionError(VaultError):
    """Raised when decryption operations fail."""

    pass


class Vault:
    """Manages encrypted storage of secrets using age encryption."""

    def __init__(
        self, vault_file: str = "secrets.vault", identity_file: Optional[str] = None
    ):
        """Initialize vault with file path and optional identity file.

        Args:
            vault_file: Path to the encrypted vault file
            identity_file: Path to the age identity (private key) file
        """
        self.vault_file = Path(vault_file)
        self.identity_file = Path(identity_file) if identity_file else None

    def generate_key_pair(self, output_file: str) -> str:
        """Generate a new age key pair.

        Args:
            output_file: Path to save the private key

        Returns:
            The public key string

        Raises:
            KeyGenerationError: If key generation fails
        """
        try:
            result = subprocess.run(
                ["age-keygen", "-o", output_file],
                capture_output=True,
                text=True,
                check=True,
            )

            # Extract public key from stderr output
            for line in result.stderr.split("\n"):
                if line.startswith("# public key: "):
                    return line.replace("# public key: ", "").strip()

            raise KeyGenerationError(
                "Could not extract public key from age-keygen output"
            )

        except subprocess.CalledProcessError as e:
            raise KeyGenerationError(f"Failed to generate key pair: {e.stderr}")
        except FileNotFoundError:
            raise KeyGenerationError(
                "age-keygen not found. Please install age encryption tool."
            )

    def _get_vault_data(self) -> Dict[str, str]:
        """Load and decrypt the vault data.

        Returns:
            Dictionary of key-value pairs from the vault

        Raises:
            DecryptionError: If decryption fails
        """
        if not self.vault_file.exists():
            return {}

        if not self.identity_file or not self.identity_file.exists():
            raise DecryptionError("Identity file not found or not specified")

        try:
            result = subprocess.run(
                ["age", "-d", "-i", str(self.identity_file), str(self.vault_file)],
                capture_output=True,
                text=True,
                check=True,
            )

            result_data = json.loads(result.stdout)
            if not isinstance(result_data, dict):
                raise DecryptionError("Invalid vault format: expected JSON object")
            return result_data

        except subprocess.CalledProcessError as e:
            raise DecryptionError(f"Failed to decrypt vault: {e.stderr}")
        except json.JSONDecodeError as e:
            raise DecryptionError(f"Invalid vault format: {e}")
        except FileNotFoundError:
            raise DecryptionError("age not found. Please install age encryption tool.")

    def _save_vault_data(self, data: Dict[str, str], recipients: List[str]) -> None:
        """Encrypt and save the vault data.

        Args:
            data: Dictionary of key-value pairs to save
            recipients: List of public keys to encrypt for

        Raises:
            EncryptionError: If encryption fails
        """
        if not recipients:
            raise EncryptionError("No recipients specified for encryption")

        try:
            # Create temp file with JSON data
            with tempfile.NamedTemporaryFile(mode="w", delete=False) as temp_file:
                json.dump(data, temp_file, indent=2)
                temp_file_path = temp_file.name

            # Build age command with recipients
            cmd = ["age"]
            for recipient in recipients:
                cmd.extend(["-r", recipient])
            cmd.extend(["-o", str(self.vault_file), temp_file_path])

            result = subprocess.run(cmd, capture_output=True, text=True, check=True)

            # Clean up temp file
            os.unlink(temp_file_path)

        except subprocess.CalledProcessError as e:
            if "temp_file_path" in locals():
                os.unlink(temp_file_path)
            raise EncryptionError(f"Failed to encrypt vault: {e.stderr}")
        except FileNotFoundError:
            if "temp_file_path" in locals():
                os.unlink(temp_file_path)
            raise EncryptionError("age not found. Please install age encryption tool.")

    def add_secret(self, key: str, value: str, recipients: List[str]) -> None:
        """Add a secret to the vault.

        Args:
            key: The secret name/key
            value: The secret value
            recipients: List of public keys to encrypt for
        """
        data = self._get_vault_data()
        data[key] = value
        self._save_vault_data(data, recipients)

    def get_secret(self, key: str) -> Optional[str]:
        """Retrieve a secret from the vault.

        Args:
            key: The secret name/key

        Returns:
            The secret value or None if not found
        """
        data = self._get_vault_data()
        return data.get(key)

    def list_secrets(self) -> List[str]:
        """List all secret keys in the vault.

        Returns:
            List of secret names
        """
        data = self._get_vault_data()
        return list(data.keys())

    def edit_secret(self, key: str, new_value: str, recipients: List[str]) -> None:
        """Edit an existing secret in the vault.

        Args:
            key: The secret name/key
            new_value: The new secret value
            recipients: List of public keys to encrypt for

        Raises:
            VaultError: If the secret doesn't exist
        """
        data = self._get_vault_data()
        if key not in data:
            raise VaultError(f"Secret '{key}' not found")

        data[key] = new_value
        self._save_vault_data(data, recipients)

    def delete_secret(self, key: str, recipients: List[str]) -> None:
        """Delete a secret from the vault.

        Args:
            key: The secret name/key to delete
            recipients: List of public keys to encrypt for

        Raises:
            VaultError: If the secret doesn't exist
        """
        data = self._get_vault_data()
        if key not in data:
            raise VaultError(f"Secret '{key}' not found")

        del data[key]
        self._save_vault_data(data, recipients)
