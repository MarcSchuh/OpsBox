"""Tests for the password_manager module."""

import logging
import subprocess
from unittest.mock import Mock, patch

import pytest

from opsbox.backup.exceptions import PasswordIsEmptyError, PasswordRetrievalFailedError
from opsbox.backup.password_manager import PasswordManager


class TestPasswordManager:
    """Test cases for PasswordManager functionality."""

    @pytest.fixture
    def logger(self) -> Mock:
        """Create a mock logger for testing."""
        return Mock(spec=logging.Logger)

    @pytest.fixture
    def password_manager(self, logger) -> PasswordManager:
        """Create a PasswordManager instance for testing."""
        return PasswordManager(logger)

    def test_get_restic_password_with_direct_password(self, password_manager) -> None:
        """Test that password is returned when provided directly."""
        password = password_manager.get_restic_password(
            password_lookup_1="service",
            password_lookup_2="username",
            restic_password="direct_password_123",
        )

        assert password == "direct_password_123"
        password_manager.logger.debug.assert_called()

    def test_get_restic_password_from_secret_tool(self, password_manager) -> None:
        """Test that password is retrieved from secret-tool successfully."""
        mock_result = Mock()
        mock_result.returncode = 0
        mock_result.stdout = "retrieved_password_123\n"

        with patch("subprocess.run", return_value=mock_result):
            password = password_manager.get_restic_password(
                password_lookup_1="service",
                password_lookup_2="username",
                restic_password=None,
            )

            assert password == "retrieved_password_123"
            password_manager.logger.debug.assert_called()

    def test_get_restic_password_empty_direct_password(self, password_manager) -> None:
        """Test that PasswordIsEmptyError is raised for empty direct password."""
        with pytest.raises(
            PasswordIsEmptyError,
            match="Provided restic password is empty",
        ):
            password_manager.get_restic_password(
                password_lookup_1="service",
                password_lookup_2="username",
                restic_password="   ",  # Whitespace only
            )

    def test_get_restic_password_empty_from_secret_tool(self, password_manager) -> None:
        """Test that PasswordIsEmptyError is raised for empty retrieved password."""
        mock_result = Mock()
        mock_result.returncode = 0
        mock_result.stdout = "   \n"  # Whitespace only

        with patch("subprocess.run", return_value=mock_result):
            with pytest.raises(
                PasswordIsEmptyError,
                match="Retrieved password is empty",
            ):
                password_manager.get_restic_password(
                    password_lookup_1="service",
                    password_lookup_2="username",
                    restic_password=None,
                )

    def test_get_restic_password_secret_tool_not_found(self, password_manager) -> None:
        """Test that PasswordRetrievalFailedError is raised when secret-tool is not found."""
        with patch(
            "subprocess.run",
            side_effect=FileNotFoundError("secret-tool not found"),
        ):
            with pytest.raises(
                PasswordRetrievalFailedError,
                match="secret-tool command not found",
            ):
                password_manager.get_restic_password(
                    password_lookup_1="service",
                    password_lookup_2="username",
                    restic_password=None,
                )

    def test_get_restic_password_secret_tool_timeout(self, password_manager) -> None:
        """Test that PasswordRetrievalFailedError is raised when secret-tool times out."""
        with patch(
            "subprocess.run",
            side_effect=subprocess.TimeoutExpired("secret-tool", 30),
        ):
            with pytest.raises(
                PasswordRetrievalFailedError,
                match="secret-tool command timed out",
            ):
                password_manager.get_restic_password(
                    password_lookup_1="service",
                    password_lookup_2="username",
                    restic_password=None,
                )

    def test_get_restic_password_secret_tool_failure(self, password_manager) -> None:
        """Test that PasswordRetrievalFailedError is raised when secret-tool command fails."""
        mock_result = Mock()
        mock_result.returncode = 1
        mock_result.stderr = "No matching secret found"

        with patch(
            "subprocess.run",
            side_effect=subprocess.CalledProcessError(
                1,
                "secret-tool",
                stderr="No matching secret found",
            ),
        ):
            with pytest.raises(
                PasswordRetrievalFailedError,
                match="secret-tool command failed",
            ):
                password_manager.get_restic_password(
                    password_lookup_1="service",
                    password_lookup_2="username",
                    restic_password=None,
                )

    def test_get_restic_password_secret_tool_non_zero_exit(
        self,
        password_manager,
    ) -> None:
        """Test that PasswordRetrievalFailedError is raised when secret-tool returns non-zero exit code."""
        mock_result = Mock()
        mock_result.returncode = 1
        mock_result.stderr = "Error message"

        with patch("subprocess.run", return_value=mock_result):
            with pytest.raises(
                PasswordRetrievalFailedError,
                match="secret-tool returned non-zero exit code",
            ):
                password_manager.get_restic_password(
                    password_lookup_1="service",
                    password_lookup_2="username",
                    restic_password=None,
                )

    def test_get_restic_password_strips_whitespace(self, password_manager) -> None:
        """Test that retrieved password has whitespace stripped."""
        mock_result = Mock()
        mock_result.returncode = 0
        mock_result.stdout = "  password_with_whitespace  \n"

        with patch("subprocess.run", return_value=mock_result):
            password = password_manager.get_restic_password(
                password_lookup_1="service",
                password_lookup_2="username",
                restic_password=None,
            )

            assert password == "password_with_whitespace"

    def test_secret_tool_invoked_with_exact_command_and_kwargs(
        self,
        password_manager,
    ) -> None:
        """Test that secret-tool runs with the exact command line and safety kwargs."""
        mock_result = Mock()
        mock_result.returncode = 0
        mock_result.stdout = "retrieved_password_123\n"

        with patch("subprocess.run", return_value=mock_result) as mock_run:
            password = password_manager.get_restic_password(
                password_lookup_1="service",
                password_lookup_2="username",
                restic_password=None,
            )

            assert password == "retrieved_password_123"
            mock_run.assert_called_once_with(
                ["secret-tool", "lookup", "service", "username"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )

    def test_direct_password_skips_secret_tool(self, password_manager) -> None:
        """Test that a direct password never triggers a secret-tool call."""
        with patch("subprocess.run") as mock_run:
            password = password_manager.get_restic_password(
                password_lookup_1="service",
                password_lookup_2="username",
                restic_password="direct_password_123",
            )

            assert password == "direct_password_123"
            mock_run.assert_not_called()

    def test_secret_tool_failure_logs_error(self, password_manager) -> None:
        """Test that a non-zero secret-tool exit is logged with its stderr."""
        mock_result = Mock()
        mock_result.returncode = 1
        mock_result.stderr = "secret not found"

        with patch("subprocess.run", return_value=mock_result):
            with pytest.raises(PasswordRetrievalFailedError):
                password_manager.get_restic_password(
                    password_lookup_1="service",
                    password_lookup_2="username",
                    restic_password=None,
                )

            password_manager.logger.error.assert_called_once_with(
                "secret-tool returned non-zero exit code: secret not found",
            )


if __name__ == "__main__":
    pytest.main([__file__])
