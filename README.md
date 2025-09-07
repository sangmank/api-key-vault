# API Key Vault

A secure CLI tool for managing API keys and secrets using age encryption.

## Features

- **Secure Encryption**: Uses age encryption with public/private key pairs
- **Multi-recipient Support**: Share vaults with team members using their public keys  
- **Simple CLI**: Easy-to-use command-line interface
- **Portable**: Encrypted vault files can be safely stored anywhere

## Prerequisites

You need to install the `age` encryption tool:

```bash
# On macOS
brew install age

# On Ubuntu/Debian
sudo apt install age

# On other systems, download from: https://github.com/FiloSottile/age
```

## Installation

```bash
# Install using pip from local directory
pip install .

# Or install in development mode
pip install -e .
```

## Quick Start

1. **Generate a key pair:**
   ```bash
   api-key-vault keygen
   ```

2. **Add a secret:**
   ```bash
   api-key-vault add --key github_token
   ```

3. **List secrets:**
   ```bash
   api-key-vault list
   ```

4. **Get a secret:**
   ```bash
   api-key-vault get --key github_token
   ```

## Commands

### Key Management
- `keygen` - Generate a new age key pair
- `recipients add <public_key>` - Add a public key to recipients
- `recipients list` - List all recipients
- `recipients remove <public_key>` - Remove a recipient

### Secret Management
- `add --key <name>` - Add a new secret
- `get --key <name>` - Retrieve a secret
- `edit --key <name>` - Edit an existing secret  
- `delete --key <name>` - Delete a secret
- `list` - List all secret names

## Configuration

The tool stores configuration in:
- Linux/macOS: `~/.config/api-key-vault/`
- Windows: `%APPDATA%/api-key-vault/`

Files:
- `key.txt` - Your private key (keep secure!)
- `recipients` - List of public keys for encryption

## Security Notes

- Never share your private key (`key.txt`)
- The encrypted vault file can be safely stored in version control
- Always use strong, unique private keys
- Regularly backup your private key securely