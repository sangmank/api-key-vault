# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

This is an **api-key-vault** project - a CLI tool for securely managing API keys and secrets using age encryption. The project is currently in the conceptual/planning phase with no implementation yet.

## Architecture Concepts

The tool is designed with the following architecture principles:

- **Modular Design**: Separate CLI logic from core encryption and vault management functions
- **Encryption Backend**: Uses `age` encryption tool for asymmetric encryption with public/private key pairs
- **Multi-recipient Support**: Allows multiple public keys to decrypt the same vault (team sharing)
- **Python Implementation**: Recommended to use Python with Poetry for dependency management

## Planned CLI Commands

The conceptual API includes these commands:
- `api-key-vault keygen --output private_key.txt` - Generate new age key pair
- `api-key-vault add --key "secret_name"` - Add new secret to vault
- `api-key-vault list` - List all stored secret names  
- `api-key-vault get --key "secret_name"` - Retrieve and display a secret
- `api-key-vault edit --key "secret_name"` - Edit an existing secret

## Development Standards

- Follow PEP 8 style guide
- Use Poetry for dependency management (pyproject.toml + poetry.lock)
- Include comprehensive type hints
- Write docstrings for all public functions and classes
- Maintain clear separation between CLI interface and core vault operations

## Development Commands

- **Install dependencies**: `poetry install`
- **Run tests**: `poetry run pytest tests/ -v`
- **Run tests with coverage**: `poetry run pytest tests/ --cov=api_key_vault`
- **Format code**: `poetry run black .`
- **Check formatting**: `poetry run black --check .`
- **Type check**: `poetry run mypy api_key_vault/`
- **Lint code**: `poetry run flake8 api_key_vault/`
- **Install tool**: `poetry install` (makes `api-key-vault` command available)

## Project Structure

```
├── api_key_vault/           # Main package
│   ├── __init__.py         # Package initialization
│   ├── vault.py            # Core vault operations (Vault class)
│   └── cli.py              # Command-line interface
├── tests/                   # Test suite
│   ├── test_vault.py       # Vault class tests
│   └── test_cli.py         # CLI tests
├── pyproject.toml          # Poetry configuration
└── README.md               # User documentation
```

## Implementation Details

- **Vault class** (`vault.py`): Handles age encryption/decryption, key generation, and secret management
- **CLI module** (`cli.py`): Click-based command interface with recipient management
- **Configuration**: Stored in `~/.config/api-key-vault/` (Unix) or `%APPDATA%/api-key-vault/` (Windows)
- **Dependencies**: Only requires `click` and external `age` tool
- **Testing**: Comprehensive test suite with 37 tests covering all functionality