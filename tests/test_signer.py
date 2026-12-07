import mock
import os
import pytest

from pubtools._quay.signer_wrapper import (
    SignerWrapper,
    SigningError,
    SignEntry,
    DirectSignerWrapper,
    EntryPointNotFoundError,
)


def test_signer_wrapper_entry_point():
    with mock.patch("pkg_resources.load_entry_point") as mock_load_entry_point:
        sw = SignerWrapper(config_file="fake-config-file", settings={})
        sw.entry_point()
        mock_load_entry_point.assert_called_once_with("signer", "group", "signer")


def test_signer_remove_signatures():
    with mock.patch(
        "pubtools._quay.signer_wrapper.SignerWrapper._remove_signatures"
    ) as mock_remove:
        sw = SignerWrapper(config_file="fake-config-file", settings={})
        sw.remove_signatures(1)
        mock_remove.assert_called_once_with(
            1,
        )


def test_sign_containers_failed():
    with mock.patch("pkg_resources.load_entry_point") as mock_load_entry_point:
        sw = SignerWrapper(config_file="fake-config-file", settings={})
        sw.entry_point()
        mock_load_entry_point.return_value = {
            "signer_result": {"status": "error", "error_message": "fake-error-message"}
        }
        with pytest.raises(SigningError):
            sw._sign_containers(
                [
                    SignEntry(
                        pub_reference="",
                        reference="fake-reference",
                        digest="fake-digest",
                        signing_key="fake-signing-key",
                        arch="amd64",
                        repo="fake-repo",
                    )
                ]
            )


def test_direct_signer_wrapper_success():
    import json

    settings = {
        "pyxis_ssl_crtfile": "/path/to/cert",
        "pyxis_ssl_keyfile": "/path/to/key",
        "pyxis_server": "https://pyxis.example.com",
        "direct_sign_ktfile": "/path/to/keytab",
        "direct_sign_principal": "test@EXAMPLE.COM",
        "direct_sign_pyxis_url": "https://direct-pyxis.example.com/graphql/",
    }

    mock_ep = mock.MagicMock()
    cli_args = []

    # Simulate sign-container CLI behavior
    def mock_ep_side_effect():
        import sys

        args = sys.argv
        cli_args.append(args)
        if "sign" in args:
            output_idx = args.index("--output-file") + 1
            output_path = args[output_idx]
            with open(output_path, "w") as f:
                json.dump([{"fake": "signature"}], f)
        elif "upload" in args:
            # Check inputs during upload
            input_idx = args.index("--input-file") + 1
            input_path = args[input_idx]
            assert os.path.exists(input_path)

    mock_ep.side_effect = mock_ep_side_effect

    mock_subprocess_result = mock.MagicMock()
    mock_subprocess_result.returncode = 0

    with mock.patch("pkg_resources.load_entry_point", return_value=mock_ep), mock.patch(
        "pubtools._quay.signer_wrapper.get_pyxis_ssl_paths",
        return_value=("/path/to/cert", "/path/to/key"),
    ), mock.patch("subprocess.run", return_value=mock_subprocess_result) as mock_run:

        sw = DirectSignerWrapper(config_file="fake-config-file", settings=settings)

        sign_entries = [
            SignEntry(
                pub_reference="pub-ref",
                reference="fake-reference",
                digest="fake-digest",
                signing_key="fake-signing-key",
                arch="amd64",
                repo="fake-repo",
            )
        ]

        sw._sign_containers(sign_entries)

        assert mock_ep.call_count == 2
        assert mock_run.call_count == 1
        upload_args = next(args for args in cli_args if "upload" in args)
        assert upload_args[upload_args.index("--pyxis-url") + 1] == (
            "https://direct-pyxis.example.com/graphql/"
        )


def test_direct_signer_wrapper_signs_before_push():
    assert DirectSignerWrapper.pre_push is True


def test_direct_signer_wrapper_uses_configured_key_alias():
    settings = {
        "pyxis_server": "https://pyxis.example.com",
        "direct_sign_pyxis_url": "https://direct-pyxis.example.com/graphql/",
        "direct_sign_ktfile": "/path/to/keytab",
        "direct_sign_principal": "test@EXAMPLE.COM",
        "direct_sign_key_aliases": {"production-key": "production-key-alias"},
    }
    sign_entry = SignEntry(
        pub_reference="pub-ref",
        reference="fake-reference",
        digest="fake-digest",
        signing_key="production-key",
        arch="amd64",
        repo="fake-repo",
    )

    sw = DirectSignerWrapper(config_file="fake-config-file", settings=settings)

    with mock.patch.object(sw, "_run_cli") as run_cli:
        sw._sign_containers_ep_args([sign_entry])

    args = run_cli.call_args.args[0]
    input_path = args[args.index("--input-file") + 1]
    try:
        import json

        with open(input_path) as input_file:
            assert json.load(input_file) == [
                {
                    "reference": "fake-reference",
                    "digest": "fake-digest",
                    "key": "production-key-alias",
                }
            ]
    finally:
        os.unlink(input_path)
        os.unlink(args[args.index("--output-file") + 1])


def test_direct_signer_wrapper_failure():
    settings = {
        "pyxis_server": "https://pyxis.example.com",
        "direct_sign_pyxis_url": "https://direct-pyxis.example.com/graphql/",
        "direct_sign_ktfile": "/path/to/keytab",
        "direct_sign_principal": "test@EXAMPLE.COM",
    }

    mock_ep = mock.MagicMock()
    # Simulate non-zero CLI status exit
    mock_ep.side_effect = SystemExit(1)

    mock_subprocess_result = mock.MagicMock()
    mock_subprocess_result.returncode = 0

    with mock.patch("pkg_resources.load_entry_point", return_value=mock_ep), mock.patch(
        "pubtools._quay.signer_wrapper.get_pyxis_ssl_paths",
        return_value=("/path/to/cert", "/path/to/key"),
    ), mock.patch("subprocess.run", return_value=mock_subprocess_result):

        sw = DirectSignerWrapper(config_file="fake-config-file", settings=settings)

        sign_entries = [
            SignEntry(
                pub_reference="pub-ref",
                reference="fake-reference",
                digest="fake-digest",
                signing_key="fake-signing-key",
                arch="amd64",
                repo="fake-repo",
            )
        ]

        with pytest.raises(SigningError) as excinfo:
            sw._sign_containers(sign_entries)

        assert "sign-container failed with exit code 1" in str(excinfo.value)


def test_direct_signer_wrapper_does_not_pass_proxy_environment(monkeypatch):
    settings = {
        "pyxis_server": "https://pyxis.example.com",
        "direct_sign_pyxis_url": "https://direct-pyxis.example.com/graphql/",
        "direct_sign_ktfile": "/path/to/keytab",
        "direct_sign_principal": "test@EXAMPLE.COM",
    }
    proxy_vars = {
        "HTTP_PROXY": "http://proxy.example.com:8080",
        "HTTPS_PROXY": "http://proxy.example.com:8080",
        "http_proxy": "http://proxy.example.com:8080",
        "https_proxy": "http://proxy.example.com:8080",
    }
    for name, value in proxy_vars.items():
        monkeypatch.setenv(name, value)

    def mock_ep():
        for name in proxy_vars:
            assert name not in os.environ

    with mock.patch("pkg_resources.load_entry_point", return_value=mock_ep):
        sw = DirectSignerWrapper(config_file="fake-config-file", settings=settings)
        sw._run_cli(["sign"])

    for name, value in proxy_vars.items():
        assert os.environ[name] == value


def test_direct_signer_wrapper_passes_proxy_environment_to_upload(monkeypatch):
    settings = {
        "pyxis_server": "https://pyxis.example.com",
        "direct_sign_pyxis_url": "https://direct-pyxis.example.com/graphql/",
        "direct_sign_ktfile": "/path/to/keytab",
        "direct_sign_principal": "test@EXAMPLE.COM",
    }
    proxy_vars = {
        "HTTP_PROXY": "http://proxy.example.com:8080",
        "HTTPS_PROXY": "http://proxy.example.com:8080",
        "http_proxy": "http://proxy.example.com:8080",
        "https_proxy": "http://proxy.example.com:8080",
    }
    for name, value in proxy_vars.items():
        monkeypatch.setenv(name, value)

    def mock_ep():
        for name, value in proxy_vars.items():
            assert os.environ[name] == value

    with mock.patch("pkg_resources.load_entry_point", return_value=mock_ep):
        sw = DirectSignerWrapper(config_file="fake-config-file", settings=settings)
        sw._run_cli(["upload"])


def test_entry_point_not_found():
    # Simulate entry point loading failure
    with mock.patch(
        "pkg_resources.load_entry_point", side_effect=ImportError("mocked import error")
    ):
        sw = SignerWrapper(config_file="fake-config-file", settings={})
        with pytest.raises(EntryPointNotFoundError) as excinfo:
            _ = sw.entry_point

        assert "is not available: mocked import error" in str(excinfo.value)


def test_direct_signer_wrapper_remove_signatures():
    from pubtools._quay.signer_wrapper import DirectSignerWrapper

    settings = {
        "pyxis_server": "https://pyxis.example.com",
        "direct_sign_pyxis_url": "https://direct-pyxis.example.com/graphql/",
        "direct_sign_ktfile": "/path/to/keytab",
        "direct_sign_principal": "test@EXAMPLE.COM",
    }

    mock_run_entrypoint = mock.MagicMock()

    with mock.patch(
        "pubtools._quay.signer_wrapper.run_entrypoint_mod", mock_run_entrypoint
    ), mock.patch(
        "pubtools._quay.signer_wrapper.get_pyxis_ssl_paths",
        return_value=("/path/to/cert", "/path/to/key"),
    ):

        def mock_fetch_signatures(manifest_digests):
            yield {
                "manifest_digest": "fake-digest",
                "reference": "fake-repo:fake-tag",
                "repository": "fake-repo",
                "_id": "fake-sig-id-123",
                "sig_key_id": "fake-signing-key",
            }

        sw = DirectSignerWrapper(config_file="fake-config-file", settings=settings)
        sw._fetch_signatures = mock_fetch_signatures

        # Call remove_signatures
        sw.remove_signatures([("fake-digest", "fake-tag", "fake-repo")])

        # Verify run_entrypoint_mod was called to delete the signatures with the filtered IDs
        mock_run_entrypoint.assert_called_once()
        args = mock_run_entrypoint.call_args[0]
        assert args[0] == ("pubtools-pyxis", "mod", "pubtools-pyxis-delete-signatures")
        assert args[1] == "pubtools-pyxis-delete-signatures"
        cli_args = args[2]
        assert "--pyxis-server" in cli_args
        assert "https://pyxis.example.com" in cli_args
        assert "--ids" in cli_args
        assert "--request-threads" in cli_args


def test_direct_signer_wrapper_fetch_signatures():
    from pubtools._quay.signer_wrapper import DirectSignerWrapper

    settings = {
        "pyxis_server": "https://pyxis.example.com",
        "direct_sign_pyxis_url": "https://direct-pyxis.example.com/graphql/",
        "direct_sign_ktfile": "/path/to/keytab",
        "direct_sign_principal": "test@EXAMPLE.COM",
    }

    mock_run_entrypoint = mock.MagicMock(return_value=[{"sig": "data"}])

    with mock.patch(
        "pubtools._quay.signer_wrapper.run_entrypoint_mod", mock_run_entrypoint
    ), mock.patch(
        "pubtools._quay.signer_wrapper.get_pyxis_ssl_paths",
        return_value=("/path/to/cert", "/path/to/key"),
    ):

        sw = DirectSignerWrapper(config_file="fake-config-file", settings=settings)
        sigs = list(sw._fetch_signatures(["fake-digest"]))

        assert sigs == [{"sig": "data"}]
        mock_run_entrypoint.assert_called_once()
        args = mock_run_entrypoint.call_args[0]
        assert args[0] == ("pubtools-pyxis", "mod", "pubtools-pyxis-get-signatures")
        assert "--request-threads" not in args[2]


def test_direct_signer_wrapper_kinit_failure():
    from pubtools._quay.signer_wrapper import DirectSignerWrapper, SigningError

    settings = {
        "pyxis_server": "https://pyxis.example.com",
        "direct_sign_pyxis_url": "https://direct-pyxis.example.com/graphql/",
        "direct_sign_ktfile": "/path/to/keytab",
        "direct_sign_principal": "test@EXAMPLE.COM",
    }

    mock_subprocess_result = mock.MagicMock()
    mock_subprocess_result.returncode = 1
    mock_subprocess_result.stdout = "kinit error output"
    mock_subprocess_result.stderr = "kinit stderr"

    with mock.patch("subprocess.run", return_value=mock_subprocess_result):
        sw = DirectSignerWrapper(config_file="fake-config-file", settings=settings)

        sign_entries = [
            SignEntry(
                pub_reference="pub-ref",
                reference="fake-reference",
                digest="fake-digest",
                signing_key="fake-signing-key",
                arch="amd64",
                repo="fake-repo",
            )
        ]

        with pytest.raises(SigningError) as excinfo:
            sw._sign_containers(sign_entries)

        assert "Kerberos authentication failed" in str(excinfo.value)


def test_direct_signer_wrapper_missing_output_file():
    from pubtools._quay.signer_wrapper import DirectSignerWrapper, SigningError

    settings = {
        "pyxis_server": "https://pyxis.example.com",
        "direct_sign_pyxis_url": "https://direct-pyxis.example.com/graphql/",
        "direct_sign_ktfile": "/path/to/keytab",
        "direct_sign_principal": "test@EXAMPLE.COM",
    }

    with mock.patch(
        "pubtools._quay.signer_wrapper.get_pyxis_ssl_paths",
        return_value=("/path/to/cert", "/path/to/key"),
    ):
        sw = DirectSignerWrapper(config_file="fake-config-file", settings=settings)

        # Test with empty dict (no output_file)
        with pytest.raises(SigningError) as excinfo:
            sw._run_store_signed({})

        assert "No signed output file path found in results" in str(excinfo.value)

        # Test with None output_file
        with pytest.raises(SigningError) as excinfo:
            sw._run_store_signed({"output_file": None})

        assert "No signed output file path found in results" in str(excinfo.value)
