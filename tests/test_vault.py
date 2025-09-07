"""Tests for the vault module."""

import json
import tempfile
import subprocess
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from api_key_vault.vault import (
    Vault,
    VaultError,
    KeyGenerationError,
    EncryptionError,
    DecryptionError,
)


class TestVault:
    """Test cases for the Vault class."""

    def setup_method(self):
        """Set up test fixtures."""
        self.temp_dir = Path(tempfile.mkdtemp())
        self.vault_file = self.temp_dir / "test.vault"
        self.identity_file = self.temp_dir / "test_key.txt"
        self.vault = Vault(str(self.vault_file), str(self.identity_file))

    def teardown_method(self):
        """Clean up test fixtures."""
        import shutil

        shutil.rmtree(self.temp_dir)

    @patch("subprocess.run")
    def test_generate_key_pair_success(self, mock_run):
        """Test successful key pair generation."""
        mock_result = MagicMock()
        mock_result.stderr = "# created: 2023-01-01T00:00:00Z\n# public key: age1234567890abcdef\nAGE-SECRET-KEY-1234567890ABCDEF"
        mock_run.return_value = mock_result

        output_file = str(self.temp_dir / "new_key.txt")
        public_key = self.vault.generate_key_pair(output_file)

        assert public_key == "age1234567890abcdef"
        mock_run.assert_called_once_with(
            ["age-keygen", "-o", output_file],
            capture_output=True,
            text=True,
            check=True,
        )

    @patch("subprocess.run")
    def test_generate_key_pair_failure(self, mock_run):
        """Test key pair generation failure."""
        mock_run.side_effect = subprocess.CalledProcessError(
            1, "age-keygen", stderr="Error occurred"
        )

        with pytest.raises(KeyGenerationError, match="Failed to generate key pair"):
            self.vault.generate_key_pair("test_key.txt")

    @patch("subprocess.run")
    def test_generate_key_pair_age_not_found(self, mock_run):
        """Test key pair generation when age is not installed."""
        mock_run.side_effect = FileNotFoundError()

        with pytest.raises(KeyGenerationError, match="age-keygen not found"):
            self.vault.generate_key_pair("test_key.txt")

    def test_get_vault_data_empty_vault(self):
        """Test loading data from non-existent vault."""
        result = self.vault._get_vault_data()
        assert result == {}

    @patch("subprocess.run")
    def test_get_vault_data_success(self, mock_run):
        """Test successful vault data loading."""
        test_data = {"api_key": "secret123", "token": "abc456"}
        mock_result = MagicMock()
        mock_result.stdout = json.dumps(test_data)
        mock_run.return_value = mock_result

        # Create dummy vault file
        self.vault_file.write_text("encrypted_content")
        self.identity_file.write_text("AGE-SECRET-KEY-123")

        result = self.vault._get_vault_data()

        assert result == test_data
        mock_run.assert_called_once_with(
            ["age", "-d", "-i", str(self.identity_file), str(self.vault_file)],
            capture_output=True,
            text=True,
            check=True,
        )

    @patch("subprocess.run")
    def test_get_vault_data_decryption_failure(self, mock_run):
        """Test vault data loading with decryption failure."""
        mock_run.side_effect = subprocess.CalledProcessError(
            1, "age", stderr="Decryption failed"
        )

        self.vault_file.write_text("encrypted_content")
        self.identity_file.write_text("AGE-SECRET-KEY-123")

        with pytest.raises(DecryptionError, match="Failed to decrypt vault"):
            self.vault._get_vault_data()

    def test_get_vault_data_no_identity_file(self):
        """Test vault data loading without identity file."""
        self.vault_file.write_text("encrypted_content")

        with pytest.raises(DecryptionError, match="Identity file not found"):
            self.vault._get_vault_data()

    @patch("os.unlink")
    @patch("tempfile.NamedTemporaryFile")
    @patch("subprocess.run")
    def test_save_vault_data_success(self, mock_run, mock_temp, mock_unlink):
        """Test successful vault data saving."""
        test_data = {"key1": "value1", "key2": "value2"}
        recipients = ["age1234567890abcdef", "age0987654321fedcba"]

        # Mock the context manager for NamedTemporaryFile
        mock_temp_file = MagicMock()
        mock_temp_file.name = "/tmp/temp_vault_123"
        mock_temp.return_value.__enter__.return_value = mock_temp_file

        mock_result = MagicMock()
        mock_run.return_value = mock_result

        self.vault._save_vault_data(test_data, recipients)

        # Verify the subprocess call
        expected_cmd = [
            "age",
            "-r",
            "age1234567890abcdef",
            "-r",
            "age0987654321fedcba",
            "-o",
            str(self.vault_file),
            "/tmp/temp_vault_123",
        ]
        mock_run.assert_called_once_with(
            expected_cmd, capture_output=True, text=True, check=True
        )

        # Verify file operations
        mock_unlink.assert_called_once_with("/tmp/temp_vault_123")

    def test_save_vault_data_no_recipients(self):
        """Test vault data saving with no recipients."""
        with pytest.raises(EncryptionError, match="No recipients specified"):
            self.vault._save_vault_data({"key": "value"}, [])

    @patch("api_key_vault.vault.Vault._get_vault_data")
    @patch("api_key_vault.vault.Vault._save_vault_data")
    def test_add_secret(self, mock_save, mock_get):
        """Test adding a secret."""
        mock_get.return_value = {"existing": "secret"}
        recipients = ["age1234567890abcdef"]

        self.vault.add_secret("new_key", "new_value", recipients)

        expected_data = {"existing": "secret", "new_key": "new_value"}
        mock_save.assert_called_once_with(expected_data, recipients)

    @patch("api_key_vault.vault.Vault._get_vault_data")
    def test_get_secret_exists(self, mock_get):
        """Test retrieving an existing secret."""
        mock_get.return_value = {"api_key": "secret123"}

        result = self.vault.get_secret("api_key")
        assert result == "secret123"

    @patch("api_key_vault.vault.Vault._get_vault_data")
    def test_get_secret_not_exists(self, mock_get):
        """Test retrieving a non-existent secret."""
        mock_get.return_value = {"api_key": "secret123"}

        result = self.vault.get_secret("nonexistent")
        assert result is None

    @patch("api_key_vault.vault.Vault._get_vault_data")
    def test_list_secrets(self, mock_get):
        """Test listing secrets."""
        mock_get.return_value = {"key1": "value1", "key2": "value2", "key3": "value3"}

        result = self.vault.list_secrets()
        assert sorted(result) == ["key1", "key2", "key3"]

    @patch("api_key_vault.vault.Vault._get_vault_data")
    @patch("api_key_vault.vault.Vault._save_vault_data")
    def test_edit_secret_exists(self, mock_save, mock_get):
        """Test editing an existing secret."""
        mock_get.return_value = {"api_key": "old_value", "other": "value"}
        recipients = ["age1234567890abcdef"]

        self.vault.edit_secret("api_key", "new_value", recipients)

        expected_data = {"api_key": "new_value", "other": "value"}
        mock_save.assert_called_once_with(expected_data, recipients)

    @patch("api_key_vault.vault.Vault._get_vault_data")
    def test_edit_secret_not_exists(self, mock_get):
        """Test editing a non-existent secret."""
        mock_get.return_value = {"other": "value"}

        with pytest.raises(VaultError, match="Secret 'nonexistent' not found"):
            self.vault.edit_secret("nonexistent", "new_value", ["age123"])

    @patch("api_key_vault.vault.Vault._get_vault_data")
    @patch("api_key_vault.vault.Vault._save_vault_data")
    def test_delete_secret_exists(self, mock_save, mock_get):
        """Test deleting an existing secret."""
        mock_get.return_value = {"api_key": "value", "other": "value2"}
        recipients = ["age1234567890abcdef"]

        self.vault.delete_secret("api_key", recipients)

        expected_data = {"other": "value2"}
        mock_save.assert_called_once_with(expected_data, recipients)

    @patch("api_key_vault.vault.Vault._get_vault_data")
    def test_delete_secret_not_exists(self, mock_get):
        """Test deleting a non-existent secret."""
        mock_get.return_value = {"other": "value"}

        with pytest.raises(VaultError, match="Secret 'nonexistent' not found"):
            self.vault.delete_secret("nonexistent", ["age123"])
