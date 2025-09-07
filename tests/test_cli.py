"""Tests for the CLI module."""

import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest
from click.testing import CliRunner

from api_key_vault.cli import (
    main,
    load_recipients,
    save_recipients,
    get_default_config_dir,
)
from api_key_vault.vault import VaultError, KeyGenerationError


class TestCLI:
    """Test cases for the CLI interface."""

    def setup_method(self):
        """Set up test fixtures."""
        self.runner = CliRunner()
        self.temp_dir = Path(tempfile.mkdtemp())

    def teardown_method(self):
        """Clean up test fixtures."""
        import shutil

        shutil.rmtree(self.temp_dir)

    def test_main_help(self):
        """Test the main help command."""
        result = self.runner.invoke(main, ["--help"])
        assert result.exit_code == 0
        assert "API Key Vault" in result.output
        assert "keygen" in result.output
        assert "add" in result.output
        assert "list" in result.output
        assert "get" in result.output

    @patch("api_key_vault.cli.Vault")
    def test_keygen_command(self, mock_vault_class):
        """Test the keygen command."""
        mock_vault = MagicMock()
        mock_vault.generate_key_pair.return_value = "age1234567890abcdef"
        mock_vault_class.return_value = mock_vault

        with self.runner.isolated_filesystem():
            with patch(
                "api_key_vault.cli.get_default_config_dir", return_value=Path(".")
            ):
                with patch("api_key_vault.cli.load_recipients", return_value=[]):
                    with patch("api_key_vault.cli.save_recipients") as mock_save:
                        result = self.runner.invoke(main, ["keygen"], input="y\n")

        assert result.exit_code == 0
        assert "Private key saved to" in result.output
        assert "Public key: age1234567890abcdef" in result.output
        mock_vault.generate_key_pair.assert_called_once()
        mock_save.assert_called_once()

    @patch("api_key_vault.cli.Vault")
    def test_keygen_command_failure(self, mock_vault_class):
        """Test keygen command with failure."""
        mock_vault = MagicMock()
        mock_vault.generate_key_pair.side_effect = KeyGenerationError(
            "Key generation failed"
        )
        mock_vault_class.return_value = mock_vault

        with patch("api_key_vault.cli.get_default_config_dir", return_value=Path(".")):
            result = self.runner.invoke(main, ["keygen"])

        assert result.exit_code == 1
        assert "Error: Key generation failed" in result.output

    @patch("api_key_vault.cli.Vault")
    def test_add_command(self, mock_vault_class):
        """Test the add command."""
        mock_vault = MagicMock()
        mock_vault_class.return_value = mock_vault

        with patch("api_key_vault.cli.load_recipients", return_value=["age123"]):
            result = self.runner.invoke(
                main, ["add", "--key", "test_key", "--value", "test_value"]
            )

        assert result.exit_code == 0
        assert "Secret 'test_key' added to vault" in result.output
        mock_vault.add_secret.assert_called_once_with(
            "test_key", "test_value", ["age123"]
        )

    @patch("api_key_vault.cli.Vault")
    def test_add_command_no_recipients(self, mock_vault_class):
        """Test add command with no recipients."""
        mock_vault = MagicMock()
        mock_vault_class.return_value = mock_vault

        with patch("api_key_vault.cli.load_recipients", return_value=[]):
            result = self.runner.invoke(
                main, ["add", "--key", "test_key", "--value", "test_value"]
            )

        assert result.exit_code == 1
        assert "No recipients configured" in result.output

    @patch("api_key_vault.cli.Vault")
    def test_add_command_prompt_value(self, mock_vault_class):
        """Test add command with prompted value."""
        mock_vault = MagicMock()
        mock_vault_class.return_value = mock_vault

        with patch("api_key_vault.cli.load_recipients", return_value=["age123"]):
            with patch("getpass.getpass", return_value="secret_value"):
                result = self.runner.invoke(main, ["add", "--key", "test_key"])

        assert result.exit_code == 0
        mock_vault.add_secret.assert_called_once_with(
            "test_key", "secret_value", ["age123"]
        )

    @patch("api_key_vault.cli.Vault")
    def test_list_command(self, mock_vault_class):
        """Test the list command."""
        mock_vault = MagicMock()
        mock_vault.list_secrets.return_value = ["key1", "key2", "key3"]
        mock_vault_class.return_value = mock_vault

        result = self.runner.invoke(main, ["list"])

        assert result.exit_code == 0
        assert "Secrets in vault:" in result.output
        assert "key1" in result.output
        assert "key2" in result.output
        assert "key3" in result.output

    @patch("api_key_vault.cli.Vault")
    def test_list_command_empty(self, mock_vault_class):
        """Test list command with empty vault."""
        mock_vault = MagicMock()
        mock_vault.list_secrets.return_value = []
        mock_vault_class.return_value = mock_vault

        result = self.runner.invoke(main, ["list"])

        assert result.exit_code == 0
        assert "No secrets in vault" in result.output

    @patch("api_key_vault.cli.Vault")
    def test_get_command(self, mock_vault_class):
        """Test the get command."""
        mock_vault = MagicMock()
        mock_vault.get_secret.return_value = "secret_value"
        mock_vault_class.return_value = mock_vault

        result = self.runner.invoke(main, ["get", "--key", "test_key"])

        assert result.exit_code == 0
        assert "test_key: secret_value" in result.output
        mock_vault.get_secret.assert_called_once_with("test_key")

    @patch("api_key_vault.cli.Vault")
    def test_get_command_not_found(self, mock_vault_class):
        """Test get command with non-existent key."""
        mock_vault = MagicMock()
        mock_vault.get_secret.return_value = None
        mock_vault_class.return_value = mock_vault

        result = self.runner.invoke(main, ["get", "--key", "nonexistent"])

        assert result.exit_code == 1
        assert "Secret 'nonexistent' not found" in result.output

    @patch("api_key_vault.cli.Vault")
    def test_edit_command(self, mock_vault_class):
        """Test the edit command."""
        mock_vault = MagicMock()
        mock_vault.get_secret.return_value = "old_value"
        mock_vault_class.return_value = mock_vault

        with patch("api_key_vault.cli.load_recipients", return_value=["age123"]):
            with patch("getpass.getpass", return_value="new_value"):
                result = self.runner.invoke(main, ["edit", "--key", "test_key"])

        assert result.exit_code == 0
        assert "Secret 'test_key' updated" in result.output
        mock_vault.edit_secret.assert_called_once_with(
            "test_key", "new_value", ["age123"]
        )

    @patch("api_key_vault.cli.Vault")
    def test_edit_command_not_found(self, mock_vault_class):
        """Test edit command with non-existent key."""
        mock_vault = MagicMock()
        mock_vault.get_secret.return_value = None
        mock_vault_class.return_value = mock_vault

        with patch("api_key_vault.cli.load_recipients", return_value=["age123"]):
            result = self.runner.invoke(main, ["edit", "--key", "nonexistent"])

        assert result.exit_code == 1
        assert "Secret 'nonexistent' not found" in result.output

    @patch("api_key_vault.cli.Vault")
    def test_delete_command(self, mock_vault_class):
        """Test the delete command."""
        mock_vault = MagicMock()
        mock_vault_class.return_value = mock_vault

        with patch("api_key_vault.cli.load_recipients", return_value=["age123"]):
            result = self.runner.invoke(
                main, ["delete", "--key", "test_key"], input="y\n"
            )

        assert result.exit_code == 0
        assert "Secret 'test_key' deleted" in result.output
        mock_vault.delete_secret.assert_called_once_with("test_key", ["age123"])

    def test_recipients_add_command(self):
        """Test adding a recipient."""
        with self.runner.isolated_filesystem():
            with patch("api_key_vault.cli.load_recipients", return_value=[]):
                with patch("api_key_vault.cli.save_recipients") as mock_save:
                    result = self.runner.invoke(
                        main, ["recipients", "add-recipient", "age1234567890abcdef"]
                    )

        assert result.exit_code == 0
        assert "Public key added to recipients list" in result.output
        mock_save.assert_called_once_with(["age1234567890abcdef"])

    def test_recipients_add_command_duplicate(self):
        """Test adding a duplicate recipient."""
        existing_key = "age1234567890abcdef"
        with self.runner.isolated_filesystem():
            with patch(
                "api_key_vault.cli.load_recipients", return_value=[existing_key]
            ):
                with patch("api_key_vault.cli.save_recipients") as mock_save:
                    result = self.runner.invoke(
                        main, ["recipients", "add-recipient", existing_key]
                    )

        assert result.exit_code == 0
        assert "Public key already in recipients list" in result.output
        mock_save.assert_not_called()

    def test_recipients_list_command(self):
        """Test listing recipients."""
        recipients = ["age1111111111111111", "age2222222222222222"]
        with patch("api_key_vault.cli.load_recipients", return_value=recipients):
            result = self.runner.invoke(main, ["recipients", "list-recipients"])

        assert result.exit_code == 0
        assert "Recipients:" in result.output
        assert "age1111111111111111" in result.output
        assert "age2222222222222222" in result.output

    def test_recipients_list_command_empty(self):
        """Test listing recipients when none exist."""
        with patch("api_key_vault.cli.load_recipients", return_value=[]):
            result = self.runner.invoke(main, ["recipients", "list-recipients"])

        assert result.exit_code == 0
        assert "No recipients configured" in result.output

    def test_recipients_remove_command(self):
        """Test removing a recipient."""
        existing_key = "age1234567890abcdef"
        with patch("api_key_vault.cli.load_recipients", return_value=[existing_key]):
            with patch("api_key_vault.cli.save_recipients") as mock_save:
                result = self.runner.invoke(
                    main, ["recipients", "remove", existing_key], input="y\n"
                )

        assert result.exit_code == 0
        assert "Public key removed from recipients list" in result.output
        mock_save.assert_called_once_with([])

    def test_load_save_recipients(self):
        """Test loading and saving recipients."""
        recipients_file = self.temp_dir / "recipients"

        # Test saving recipients
        test_recipients = ["age1111111111111111", "age2222222222222222"]

        with patch(
            "api_key_vault.cli.get_recipients_file", return_value=recipients_file
        ):
            save_recipients(test_recipients)

        # Verify file contents
        content = recipients_file.read_text()
        assert "age1111111111111111" in content
        assert "age2222222222222222" in content
        assert "# Public keys" in content

        # Test loading recipients
        with patch(
            "api_key_vault.cli.get_recipients_file", return_value=recipients_file
        ):
            loaded = load_recipients()

        assert loaded == test_recipients

    def test_load_recipients_empty_file(self):
        """Test loading recipients from non-existent file."""
        nonexistent_file = self.temp_dir / "nonexistent"

        with patch(
            "api_key_vault.cli.get_recipients_file", return_value=nonexistent_file
        ):
            result = load_recipients()

        assert result == []
