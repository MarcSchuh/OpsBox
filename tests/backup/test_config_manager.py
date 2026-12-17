"""Tests for the config_manager module."""

import json
import tempfile
from pathlib import Path

import pytest

from opsbox.backup.config_manager import BackupConfig, ConfigManager
from opsbox.backup.exceptions import ConfigurationError, InvalidResticConfigError


class TestConfigManager:
    """Test cases for ConfigManager functionality."""

    def test_load_config_from_yaml_success(self) -> None:
        """Test loading valid YAML configuration successfully."""
        with tempfile.TemporaryDirectory() as temp_dir:
            config_file = Path(temp_dir) / "config.yaml"
            email_settings = Path(temp_dir) / "email.json"
            backup_source = Path(temp_dir) / "source"
            backup_source.mkdir()
            email_settings.touch()

            config_data = {
                "backup_source": str(backup_source),
                "excluded_files": ["*.tmp", "*.log"],
                "backup_target": "sftp:user@host:/path/to/repo",
                "password_lookup_1": "service",
                "password_lookup_2": "username",
                "email_settings_path": str(email_settings),
                "file_to_check": "important_file.txt",
            }

            config_file.write_text(
                f"backup_source: {config_data['backup_source']}\n"
                f"excluded_files:\n  - '{config_data['excluded_files'][0]}'\n  - '{config_data['excluded_files'][1]}'\n"
                f"backup_target: {config_data['backup_target']}\n"
                f"password_lookup_1: {config_data['password_lookup_1']}\n"
                f"password_lookup_2: {config_data['password_lookup_2']}\n"
                f"email_settings_path: {config_data['email_settings_path']}\n"
                f"file_to_check: {config_data['file_to_check']}\n",
            )

            config = ConfigManager.load_config(str(config_file))

            assert config.backup_source == str(backup_source)
            assert config.excluded_files == config_data["excluded_files"]
            assert config.backup_target == config_data["backup_target"]
            assert config.password_lookup_1 == config_data["password_lookup_1"]
            assert config.password_lookup_2 == config_data["password_lookup_2"]

    def test_load_config_from_json_success(self) -> None:
        """Test loading valid JSON configuration successfully."""
        with tempfile.TemporaryDirectory() as temp_dir:
            config_file = Path(temp_dir) / "config.json"
            email_settings = Path(temp_dir) / "email.json"
            backup_source = Path(temp_dir) / "source"
            backup_source.mkdir()
            email_settings.touch()

            config_data = {
                "backup_source": str(backup_source),
                "excluded_files": ["*.tmp", "*.log"],
                "backup_target": "sftp:user@host:/path/to/repo",
                "password_lookup_1": "service",
                "password_lookup_2": "username",
                "email_settings_path": str(email_settings),
                "file_to_check": "important_file.txt",
            }

            config_file.write_text(json.dumps(config_data))

            config = ConfigManager.load_config(str(config_file))

            assert config.backup_source == str(backup_source)
            assert config.excluded_files == config_data["excluded_files"]
            assert config.backup_target == config_data["backup_target"]

    def test_load_config_file_not_found(self) -> None:
        """Test that ConfigurationError is raised when config file is not found."""
        with pytest.raises(ConfigurationError, match="Configuration file not found"):
            ConfigManager.load_config("/nonexistent/config.yaml")

    def test_load_config_invalid_yaml_format(self) -> None:
        """Test that ConfigurationError is raised for invalid YAML format."""
        with tempfile.TemporaryDirectory() as temp_dir:
            config_file = Path(temp_dir) / "config.yaml"
            config_file.write_text("invalid: yaml: content: [unclosed")

            with pytest.raises(
                ConfigurationError,
                match="Invalid configuration file format",
            ):
                ConfigManager.load_config(str(config_file))

    def test_load_config_invalid_json_format(self) -> None:
        """Test that ConfigurationError is raised for invalid JSON format."""
        with tempfile.TemporaryDirectory() as temp_dir:
            config_file = Path(temp_dir) / "config.json"
            config_file.write_text('{"invalid": json}')

            with pytest.raises(
                ConfigurationError,
                match="Invalid configuration file format",
            ):
                ConfigManager.load_config(str(config_file))

    def test_load_config_missing_required_field(self) -> None:
        """Test that InvalidResticConfigError is raised for missing required fields."""
        with tempfile.TemporaryDirectory() as temp_dir:
            config_file = Path(temp_dir) / "config.yaml"
            email_settings = Path(temp_dir) / "email.json"
            backup_source = Path(temp_dir) / "source"
            backup_source.mkdir()
            email_settings.touch()

            # Missing backup_target
            config_file.write_text(
                f"backup_source: {backup_source}\n"
                f"excluded_files: []\n"
                f"password_lookup_1: service\n"
                f"password_lookup_2: username\n"
                f"email_settings_path: {email_settings}\n"
                f"file_to_check: file.txt\n",
            )

            with pytest.raises(
                InvalidResticConfigError,
                match="Missing required configuration field",
            ):
                ConfigManager.load_config(str(config_file))

    def test_load_config_applies_defaults(self) -> None:
        """Test that every optional field falls back to its documented default."""
        with tempfile.TemporaryDirectory() as temp_dir:
            config_file = Path(temp_dir) / "config.yaml"
            email_settings = Path(temp_dir) / "email.json"
            backup_source = Path(temp_dir) / "source"
            backup_source.mkdir()
            email_settings.touch()

            config_file.write_text(
                f"backup_source: {backup_source}\n"
                "excluded_files: []\n"
                "backup_target: sftp:user@host:/repo\n"
                "password_lookup_1: service\n"
                "password_lookup_2: username\n"
                f"email_settings_path: {email_settings}\n"
                "file_to_check: file.txt\n",
            )

            config = ConfigManager.load_config(str(config_file))

            assert config.keep_last == "10"
            assert config.keep_daily == "21"
            assert config.keep_monthly == "5"
            assert config.ssh_key_max_retries == 12
            assert config.restic_password is None
            assert config.min_source_entries == 1
            assert config.check_read_data_subset == "20%"
            assert config.command_timeout is None
            assert config.monitored_folders == []
            assert config.backup_title == "Default backup title"
            assert config.deletion_threshold is None
            assert config.alteration_threshold is None
            assert config.addition_threshold is None
            assert config.ssh_key is None
            assert config.ssh_user is None
            assert config.network_host is None

    def test_load_config_applies_explicit_values(self) -> None:
        """Test that every optional field is read from the file when present."""
        with tempfile.TemporaryDirectory() as temp_dir:
            config_file = Path(temp_dir) / "config.yaml"
            email_settings = Path(temp_dir) / "email.json"
            backup_source = Path(temp_dir) / "source"
            backup_source.mkdir()
            email_settings.touch()

            config_file.write_text(
                f"backup_source: {backup_source}\n"
                "excluded_files: ['*.tmp']\n"
                "backup_target: sftp:user@host:/repo\n"
                f"email_settings_path: {email_settings}\n"
                "file_to_check: file.txt\n"
                "restic_password: direct_password_123\n"
                "keep_last: '3'\n"
                "keep_daily: '4'\n"
                "keep_monthly: '6'\n"
                "ssh_key_max_retries: 5\n"
                "deletion_threshold: 10\n"
                "alteration_threshold: 20\n"
                "addition_threshold: 30\n"
                "monitored_folders:\n"
                "  - /monitor/a\n"
                "  - /monitor/b\n"
                "backup_title: My custom title\n"
                "min_source_entries: 7\n"
                "check_read_data_subset: 100%\n"
                "command_timeout: 300\n"
                "ssh_key: /home/user/.ssh/id_ed25519\n"
                "ssh_user: backup\n"
                "network_host: backup.example.com\n",
            )

            config = ConfigManager.load_config(str(config_file))

            assert config.keep_last == "3"
            assert config.keep_daily == "4"
            assert config.keep_monthly == "6"
            assert config.ssh_key_max_retries == 5
            assert config.restic_password == "direct_password_123"
            assert config.deletion_threshold == 10
            assert config.alteration_threshold == 20
            assert config.addition_threshold == 30
            assert config.monitored_folders == ["/monitor/a", "/monitor/b"]
            assert config.backup_title == "My custom title"
            assert config.min_source_entries == 7
            assert config.check_read_data_subset == "100%"
            assert config.command_timeout == 300
            assert config.ssh_key == "/home/user/.ssh/id_ed25519"
            assert config.ssh_user == "backup"
            assert config.network_host == "backup.example.com"
            assert config.password_lookup_1 is None
            assert config.password_lookup_2 is None

    def test_load_config_coerces_numeric_strings(self) -> None:
        """Test that YAML string values are coerced for numeric fields."""
        with tempfile.TemporaryDirectory() as temp_dir:
            config_file = Path(temp_dir) / "config.yaml"
            email_settings = Path(temp_dir) / "email.json"
            backup_source = Path(temp_dir) / "source"
            backup_source.mkdir()
            email_settings.touch()

            config_file.write_text(
                f"backup_source: {backup_source}\n"
                "excluded_files: []\n"
                "backup_target: sftp:user@host:/repo\n"
                "password_lookup_1: service\n"
                "password_lookup_2: username\n"
                f"email_settings_path: {email_settings}\n"
                "file_to_check: file.txt\n"
                'ssh_key_max_retries: "8"\n'
                'min_source_entries: "9"\n',
            )

            config = ConfigManager.load_config(str(config_file))

            assert config.ssh_key_max_retries == 8
            assert config.min_source_entries == 9

    def test_load_config_from_yml_extension(self) -> None:
        """Test that the .yml extension is treated as YAML as well."""
        with tempfile.TemporaryDirectory() as temp_dir:
            config_file = Path(temp_dir) / "config.yml"
            email_settings = Path(temp_dir) / "email.json"
            backup_source = Path(temp_dir) / "source"
            backup_source.mkdir()
            email_settings.touch()

            config_file.write_text(
                f"backup_source: {backup_source}\n"
                "excluded_files: []\n"
                "backup_target: sftp:user@host:/repo\n"
                "password_lookup_1: service\n"
                "password_lookup_2: username\n"
                f"email_settings_path: {email_settings}\n"
                "file_to_check: file.txt\n",
            )

            config = ConfigManager.load_config(str(config_file))

            assert config.backup_target == "sftp:user@host:/repo"
            assert config.keep_last == "10"


class TestBackupConfig:
    """Test cases for BackupConfig validation."""

    def test_backup_config_valid_with_password_lookups(self) -> None:
        """Test that config with password lookups validates successfully."""
        with tempfile.TemporaryDirectory() as temp_dir:
            email_settings = Path(temp_dir) / "email.json"
            backup_source = Path(temp_dir) / "source"
            backup_source.mkdir()
            email_settings.touch()

            config = BackupConfig(
                backup_source=str(backup_source),
                excluded_files=["*.tmp"],
                backup_target="sftp:user@host:/repo",
                password_lookup_1="service",
                password_lookup_2="username",
                email_settings_path=str(email_settings),
                file_to_check="file.txt",
            )

            assert config.password_lookup_1 == "service"
            assert config.password_lookup_2 == "username"
            assert config.restic_password is None

    def test_backup_config_valid_with_direct_password(self) -> None:
        """Test that config with direct password validates successfully."""
        with tempfile.TemporaryDirectory() as temp_dir:
            email_settings = Path(temp_dir) / "email.json"
            backup_source = Path(temp_dir) / "source"
            backup_source.mkdir()
            email_settings.touch()

            config = BackupConfig(
                backup_source=str(backup_source),
                excluded_files=["*.tmp"],
                backup_target="sftp:user@host:/repo",
                email_settings_path=str(email_settings),
                file_to_check="file.txt",
                restic_password="direct_password_123",
            )

            assert config.restic_password == "direct_password_123"
            assert config.password_lookup_1 is None
            assert config.password_lookup_2 is None

    def test_backup_config_missing_required_field(self) -> None:
        """Test that InvalidResticConfigError is raised for missing required fields."""
        with tempfile.TemporaryDirectory() as temp_dir:
            email_settings = Path(temp_dir) / "email.json"
            backup_source = Path(temp_dir) / "source"
            backup_source.mkdir()
            email_settings.touch()

            with pytest.raises(InvalidResticConfigError, match="Required field"):
                BackupConfig(
                    backup_source=str(backup_source),
                    excluded_files=["*.tmp"],
                    backup_target="",  # Empty required field
                    password_lookup_1="service",
                    password_lookup_2="username",
                    email_settings_path=str(email_settings),
                    file_to_check="file.txt",
                )

    def test_backup_config_empty_required_field(self) -> None:
        """Test that InvalidResticConfigError is raised for empty required fields."""
        with tempfile.TemporaryDirectory() as temp_dir:
            email_settings = Path(temp_dir) / "email.json"
            backup_source = Path(temp_dir) / "source"
            backup_source.mkdir()
            email_settings.touch()

            with pytest.raises(InvalidResticConfigError, match="Required field"):
                BackupConfig(
                    backup_source="",  # Empty
                    excluded_files=["*.tmp"],
                    backup_target="sftp:user@host:/repo",
                    password_lookup_1="service",
                    password_lookup_2="username",
                    email_settings_path=str(email_settings),
                    file_to_check="file.txt",
                )

    def test_backup_config_password_configuration_logic(self) -> None:
        """Test password configuration validation logic."""
        with tempfile.TemporaryDirectory() as temp_dir:
            email_settings = Path(temp_dir) / "email.json"
            backup_source = Path(temp_dir) / "source"
            backup_source.mkdir()
            email_settings.touch()

            # Test: Neither password nor lookups provided
            # Note: The error occurs in _validate_required_fields first, before _validate_password_configuration
            with pytest.raises(
                InvalidResticConfigError,
                match="Required field 'password_lookup_1' cannot be empty",
            ):
                BackupConfig(
                    backup_source=str(backup_source),
                    excluded_files=["*.tmp"],
                    backup_target="sftp:user@host:/repo",
                    email_settings_path=str(email_settings),
                    file_to_check="file.txt",
                    password_lookup_1=None,
                    password_lookup_2=None,
                    restic_password=None,
                )

            # Test: Both password and lookups provided (should fail)
            with pytest.raises(InvalidResticConfigError, match="Cannot provide both"):
                BackupConfig(
                    backup_source=str(backup_source),
                    excluded_files=["*.tmp"],
                    backup_target="sftp:user@host:/repo",
                    email_settings_path=str(email_settings),
                    file_to_check="file.txt",
                    password_lookup_1="service",
                    password_lookup_2="username",
                    restic_password="password",
                )

    def test_backup_config_ssh_configuration_consistency(self) -> None:
        """Test SSH configuration consistency validation."""
        with tempfile.TemporaryDirectory() as temp_dir:
            email_settings = Path(temp_dir) / "email.json"
            backup_source = Path(temp_dir) / "source"
            backup_source.mkdir()
            email_settings.touch()

            # Test: ssh_key without network_host
            with pytest.raises(
                InvalidResticConfigError,
                match="If ssh_key is set, network_host must be set",
            ):
                BackupConfig(
                    backup_source=str(backup_source),
                    excluded_files=["*.tmp"],
                    backup_target="sftp:user@host:/repo",
                    password_lookup_1="service",
                    password_lookup_2="username",
                    email_settings_path=str(email_settings),
                    file_to_check="file.txt",
                    ssh_key="/path/to/key",
                    network_host=None,
                )

            # Test: network_host without ssh_key
            with pytest.raises(
                InvalidResticConfigError,
                match="If network_host is set, ssh_key must be set",
            ):
                BackupConfig(
                    backup_source=str(backup_source),
                    excluded_files=["*.tmp"],
                    backup_target="sftp:user@host:/repo",
                    password_lookup_1="service",
                    password_lookup_2="username",
                    email_settings_path=str(email_settings),
                    file_to_check="file.txt",
                    network_host="example.com",
                    ssh_key=None,
                )

    def test_backup_config_ssh_user_required_with_ssh_key(self) -> None:
        """Test that ssh_user is required when ssh_key is set."""
        with tempfile.TemporaryDirectory() as temp_dir:
            email_settings = Path(temp_dir) / "email.json"
            backup_source = Path(temp_dir) / "source"
            backup_source.mkdir()
            email_settings.touch()

            with pytest.raises(
                InvalidResticConfigError,
                match="If ssh_key is set, ssh_user must be set",
            ):
                BackupConfig(
                    backup_source=str(backup_source),
                    excluded_files=["*.tmp"],
                    backup_target="sftp:user@host:/repo",
                    password_lookup_1="service",
                    password_lookup_2="username",
                    email_settings_path=str(email_settings),
                    file_to_check="file.txt",
                    ssh_key="/path/to/key",
                    network_host="example.com",
                    ssh_user=None,
                )

    def test_backup_config_path_validation(self) -> None:
        """Test that path validation works correctly."""
        with tempfile.TemporaryDirectory() as temp_dir:
            backup_source = Path(temp_dir) / "source"
            backup_source.mkdir()

            # Test: email_settings_path doesn't exist
            with pytest.raises(
                InvalidResticConfigError,
                match="Email settings file not found",
            ):
                BackupConfig(
                    backup_source=str(backup_source),
                    excluded_files=["*.tmp"],
                    backup_target="sftp:user@host:/repo",
                    password_lookup_1="service",
                    password_lookup_2="username",
                    email_settings_path="/nonexistent/email.json",
                    file_to_check="file.txt",
                )

            # Test: backup_source doesn't exist
            email_settings = Path(temp_dir) / "email.json"
            email_settings.touch()

            with pytest.raises(
                InvalidResticConfigError,
                match="Backup source path does not exist",
            ):
                BackupConfig(
                    backup_source="/nonexistent/source",
                    excluded_files=["*.tmp"],
                    backup_target="sftp:user@host:/repo",
                    password_lookup_1="service",
                    password_lookup_2="username",
                    email_settings_path=str(email_settings),
                    file_to_check="file.txt",
                )

    def test_backup_config_retention_policy_validation(self) -> None:
        """Test that retention policy values are validated as numeric."""
        with tempfile.TemporaryDirectory() as temp_dir:
            email_settings = Path(temp_dir) / "email.json"
            backup_source = Path(temp_dir) / "source"
            backup_source.mkdir()
            email_settings.touch()

            # Test: Invalid retention policy (non-numeric)
            with pytest.raises(
                InvalidResticConfigError,
                match="Invalid retention policy value",
            ):
                BackupConfig(
                    backup_source=str(backup_source),
                    excluded_files=["*.tmp"],
                    backup_target="sftp:user@host:/repo",
                    password_lookup_1="service",
                    password_lookup_2="username",
                    email_settings_path=str(email_settings),
                    file_to_check="file.txt",
                    keep_last="invalid",
                )

    def test_backup_config_default_values(self) -> None:
        """Test that default values are set correctly."""
        with tempfile.TemporaryDirectory() as temp_dir:
            email_settings = Path(temp_dir) / "email.json"
            backup_source = Path(temp_dir) / "source"
            backup_source.mkdir()
            email_settings.touch()

            config = BackupConfig(
                backup_source=str(backup_source),
                excluded_files=["*.tmp"],
                backup_target="sftp:user@host:/repo",
                password_lookup_1="service",
                password_lookup_2="username",
                email_settings_path=str(email_settings),
                file_to_check="file.txt",
            )

            assert config.keep_last == "10"
            assert config.keep_daily == "21"
            assert config.keep_monthly == "5"
            assert config.ssh_key_max_retries == 12

    @staticmethod
    def _base_kwargs(temp_dir: str) -> dict[str, str]:
        """Return valid BackupConfig kwargs for a temp directory."""
        email_settings = Path(temp_dir) / "email.json"
        backup_source = Path(temp_dir) / "source"
        backup_source.mkdir()
        email_settings.touch()
        return {
            "backup_source": str(backup_source),
            "excluded_files": ["*.tmp"],
            "backup_target": "sftp:user@host:/repo",
            "password_lookup_1": "service",
            "password_lookup_2": "username",
            "email_settings_path": str(email_settings),
            "file_to_check": "file.txt",
        }

    @pytest.mark.parametrize(
        "field",
        [
            "deletion_threshold",
            "alteration_threshold",
            "addition_threshold",
        ],
    )
    def test_backup_config_threshold_must_be_non_negative_int(self, field) -> None:
        """Test that thresholds reject negatives, non-integers and accept zero."""
        with tempfile.TemporaryDirectory() as temp_dir:
            base = self._base_kwargs(temp_dir)

            for invalid_value in (-1, "5", 1.5):
                with pytest.raises(
                    InvalidResticConfigError,
                    match=f"'{field}' must be a non-negative integer or null",
                ):
                    BackupConfig(**{**base, field: invalid_value})

            for valid_value in (0, 100):
                config = BackupConfig(**{**base, field: valid_value})
                assert getattr(config, field) == valid_value

    def test_backup_config_min_source_entries_validation(self) -> None:
        """Test min_source_entries rejects negatives and non-integers."""
        with tempfile.TemporaryDirectory() as temp_dir:
            base = self._base_kwargs(temp_dir)

            for invalid_value in (-1, "5", 1.5):
                with pytest.raises(
                    InvalidResticConfigError,
                    match="'min_source_entries' must be a non-negative integer",
                ):
                    BackupConfig(**{**base, "min_source_entries": invalid_value})

            for valid_value in (0, 1, 500):
                config = BackupConfig(**{**base, "min_source_entries": valid_value})
                assert config.min_source_entries == valid_value

    def test_backup_config_command_timeout_validation(self) -> None:
        """Test command_timeout accepts None/positive ints, rejects the rest."""
        with tempfile.TemporaryDirectory() as temp_dir:
            base = self._base_kwargs(temp_dir)

            for invalid_value in (0, -5, "60", 1.5, True):
                with pytest.raises(
                    InvalidResticConfigError,
                    match="'command_timeout' must be a positive integer",
                ):
                    BackupConfig(**{**base, "command_timeout": invalid_value})

            for valid_value in (None, 1, 300):
                config = BackupConfig(**{**base, "command_timeout": valid_value})
                assert config.command_timeout == valid_value

    def test_backup_config_check_read_data_subset_validation(self) -> None:
        """Test check_read_data_subset rejects empty or blank values."""
        with tempfile.TemporaryDirectory() as temp_dir:
            base = self._base_kwargs(temp_dir)

            for invalid_value in ("", "   "):
                with pytest.raises(
                    InvalidResticConfigError,
                    match="'check_read_data_subset' must be a non-empty value",
                ):
                    BackupConfig(**{**base, "check_read_data_subset": invalid_value})

            config = BackupConfig(**{**base, "check_read_data_subset": "100%"})
            assert config.check_read_data_subset == "100%"

    def test_backup_config_whitespace_password_falls_back_to_lookups(self) -> None:
        """Test that a whitespace-only restic_password is treated as absent."""
        with tempfile.TemporaryDirectory() as temp_dir:
            base = self._base_kwargs(temp_dir)

            config = BackupConfig(**{**base, "restic_password": "   "})

            assert config.restic_password == "   "
            assert config.password_lookup_1 == "service"

            # Whitespace-only password without lookups must be rejected
            with pytest.raises(
                InvalidResticConfigError,
                match="Either 'restic_password' must be provided",
            ):
                BackupConfig(
                    backup_source=base["backup_source"],
                    excluded_files=["*.tmp"],
                    backup_target="sftp:user@host:/repo",
                    email_settings_path=base["email_settings_path"],
                    file_to_check="file.txt",
                    restic_password="   ",
                )


if __name__ == "__main__":
    pytest.main([__file__])
