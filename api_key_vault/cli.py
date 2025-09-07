"""Command-line interface for the API Key Vault."""

import getpass
import os
import sys
from pathlib import Path
from typing import List, Optional

import click

from .vault import (
    Vault,
    VaultError,
    KeyGenerationError,
    EncryptionError,
    DecryptionError,
)


def get_default_config_dir() -> Path:
    """Get the default configuration directory."""
    if os.name == "nt":  # Windows
        config_dir = Path.home() / "AppData" / "Roaming" / "api-key-vault"
    else:  # Unix-like
        config_dir = Path.home() / ".config" / "api-key-vault"

    config_dir.mkdir(parents=True, exist_ok=True)
    return config_dir


def get_recipients_file() -> Path:
    """Get the path to the recipients file."""
    return get_default_config_dir() / "recipients"


def load_recipients() -> List[str]:
    """Load public keys from the recipients file."""
    recipients_file = get_recipients_file()
    if not recipients_file.exists():
        return []

    recipients = []
    with open(recipients_file) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                recipients.append(line)
    return recipients


def save_recipients(recipients: List[str]) -> None:
    """Save public keys to the recipients file."""
    recipients_file = get_recipients_file()
    with open(recipients_file, "w") as f:
        f.write("# Public keys for encrypting the vault\n")
        f.write("# One key per line\n")
        for recipient in recipients:
            f.write(f"{recipient}\n")


@click.group()
@click.option("--vault-file", default="secrets.vault", help="Path to the vault file")
@click.option("--identity-file", help="Path to the age identity file")
@click.pass_context
def main(ctx: click.Context, vault_file: str, identity_file: Optional[str]) -> None:
    """API Key Vault - Securely manage API keys using age encryption."""
    if identity_file is None:
        default_identity = get_default_config_dir() / "key.txt"
        if default_identity.exists():
            identity_file = str(default_identity)

    ctx.ensure_object(dict)
    ctx.obj["vault"] = Vault(vault_file, identity_file)
    ctx.obj["vault_file"] = vault_file


@main.command()
@click.option("--output", "-o", help="Output file for the private key")
@click.pass_context
def keygen(ctx: click.Context, output: Optional[str]) -> None:
    """Generate a new age key pair."""
    vault = ctx.obj["vault"]

    if output is None:
        output = str(get_default_config_dir() / "key.txt")

    try:
        public_key = vault.generate_key_pair(output)
        click.echo(f"Private key saved to: {output}")
        click.echo(f"Public key: {public_key}")

        # Ask if user wants to add this public key to recipients
        if click.confirm("Add this public key to recipients list?"):
            recipients = load_recipients()
            if public_key not in recipients:
                recipients.append(public_key)
                save_recipients(recipients)
                click.echo("Public key added to recipients list.")
            else:
                click.echo("Public key already in recipients list.")

    except KeyGenerationError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


@main.command()
@click.option("--key", "-k", required=True, help="Secret key name")
@click.option("--value", "-v", help="Secret value (will prompt if not provided)")
@click.pass_context
def add(ctx: click.Context, key: str, value: Optional[str]) -> None:
    """Add a new secret to the vault."""
    vault = ctx.obj["vault"]
    recipients = load_recipients()

    if not recipients:
        click.echo(
            "Error: No recipients configured. Use 'keygen' or 'recipients add' first.",
            err=True,
        )
        sys.exit(1)

    if value is None:
        value = getpass.getpass(f"Enter value for '{key}': ")

    try:
        vault.add_secret(key, value, recipients)
        click.echo(f"Secret '{key}' added to vault.")
    except (EncryptionError, DecryptionError, VaultError) as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


@main.command()
@click.pass_context
def list(ctx: click.Context) -> None:
    """List all secret keys in the vault."""
    vault = ctx.obj["vault"]

    try:
        secrets = vault.list_secrets()
        if secrets:
            click.echo("Secrets in vault:")
            for secret in sorted(secrets):
                click.echo(f"  {secret}")
        else:
            click.echo("No secrets in vault.")
    except (DecryptionError, VaultError) as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


@main.command()
@click.option("--key", "-k", required=True, help="Secret key name")
@click.option("--copy", is_flag=True, help="Copy to clipboard (requires pyperclip)")
@click.pass_context
def get(ctx: click.Context, key: str, copy: bool) -> None:
    """Retrieve a secret from the vault."""
    vault = ctx.obj["vault"]

    try:
        value = vault.get_secret(key)
        if value is None:
            click.echo(f"Error: Secret '{key}' not found.", err=True)
            sys.exit(1)

        if copy:
            try:
                import pyperclip  # type: ignore

                pyperclip.copy(value)
                click.echo(f"Secret '{key}' copied to clipboard.")
            except ImportError:
                click.echo(
                    "Error: pyperclip not installed. Install with 'pip install pyperclip'",
                    err=True,
                )
                click.echo(f"{key}: {value}")
        else:
            click.echo(f"{key}: {value}")

    except (DecryptionError, VaultError) as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


@main.command()
@click.option("--key", "-k", required=True, help="Secret key name")
@click.option("--value", "-v", help="New secret value (will prompt if not provided)")
@click.pass_context
def edit(ctx: click.Context, key: str, value: Optional[str]) -> None:
    """Edit an existing secret in the vault."""
    vault = ctx.obj["vault"]
    recipients = load_recipients()

    if not recipients:
        click.echo("Error: No recipients configured.", err=True)
        sys.exit(1)

    try:
        # Check if secret exists
        current_value = vault.get_secret(key)
        if current_value is None:
            click.echo(f"Error: Secret '{key}' not found.", err=True)
            sys.exit(1)

        if value is None:
            click.echo(f"Current value: {current_value}")
            value = getpass.getpass(f"Enter new value for '{key}': ")

        vault.edit_secret(key, value, recipients)
        click.echo(f"Secret '{key}' updated.")

    except (EncryptionError, DecryptionError, VaultError) as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


@main.command()
@click.option("--key", "-k", required=True, help="Secret key name")
@click.confirmation_option(prompt="Are you sure you want to delete this secret?")
@click.pass_context
def delete(ctx: click.Context, key: str) -> None:
    """Delete a secret from the vault."""
    vault = ctx.obj["vault"]
    recipients = load_recipients()

    if not recipients:
        click.echo("Error: No recipients configured.", err=True)
        sys.exit(1)

    try:
        vault.delete_secret(key, recipients)
        click.echo(f"Secret '{key}' deleted.")
    except (EncryptionError, DecryptionError, VaultError) as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


@main.group()
def recipients() -> None:
    """Manage recipient public keys."""
    pass


@recipients.command()
@click.argument("public_key")
def add_recipient(public_key: str) -> None:
    """Add a public key to the recipients list."""
    recipients_list = load_recipients()
    if public_key not in recipients_list:
        recipients_list.append(public_key)
        save_recipients(recipients_list)
        click.echo("Public key added to recipients list.")
    else:
        click.echo("Public key already in recipients list.")


@recipients.command()
def list_recipients() -> None:
    """List all recipient public keys."""
    recipients_list = load_recipients()
    if recipients_list:
        click.echo("Recipients:")
        for i, recipient in enumerate(recipients_list, 1):
            click.echo(f"  {i}. {recipient}")
    else:
        click.echo("No recipients configured.")


@recipients.command()
@click.argument("public_key")
@click.confirmation_option(prompt="Are you sure you want to remove this recipient?")
def remove(public_key: str) -> None:
    """Remove a public key from the recipients list."""
    recipients_list = load_recipients()
    if public_key in recipients_list:
        recipients_list.remove(public_key)
        save_recipients(recipients_list)
        click.echo("Public key removed from recipients list.")
    else:
        click.echo("Public key not found in recipients list.")


if __name__ == "__main__":
    main()
