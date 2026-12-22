import json
import unittest
from unittest.mock import Mock, patch

from ec2 import EC2
from confidential_compute import ConfigurationMissingError, ConfigurationValueError


class EC2StartupTest(unittest.TestCase):
    def setUp(self):
        self.host = EC2()
        self.host._EC2__get_secret_name_from_userdata = Mock(return_value="test-secret")
        self.host._EC2__get_current_region = Mock(return_value="us-east-1")
        self.host._EC2__get_ec2_instance_info = Mock(return_value=("i-test", "ami-test"))
        self.host._EC2__get_max_capacity = Mock(return_value={
            "enclave_memory_mb": 24576, "enclave_cpu_count": 6,
        })
        self.host._setup_auxiliaries = Mock()
        self.host._validate_auxiliaries = Mock()
        self.host.run_command = Mock()

    def start(self, **secret):
        with patch("ec2.boto3.client") as client:
            client.return_value.get_secret_value.return_value = {"SecretString": json.dumps(secret)}
            self.host.run_compute()

    def test_legacy_key_without_urls(self):
        self.start(environment="integ", api_token="example")
        config = self.host.configs
        self.assertEqual("example", config["operator_key"])
        self.assertRegex(config["uid_instance_id_prefix"], r"^ec2-[a-f0-9]{6}-ami-test$")
        self.assertNotIn("core_base_url", config)
        self.assertNotIn("optout_base_url", config)
        self.assertNotIn("--debug-mode", self.host.run_command.call_args.args[0])

    def test_explicit_settings_take_precedence(self):
        self.start(environment="integ", operator_key="current", api_token="old",
                   uid_instance_id_prefix="custom", debug_mode=True)
        self.assertEqual("current", self.host.configs["operator_key"])
        self.assertEqual("custom", self.host.configs["uid_instance_id_prefix"])
        self.assertIn("--debug-mode", self.host.run_command.call_args.args[0])

    def test_missing_key_stops_before_launch(self):
        with self.assertRaisesRegex(ConfigurationMissingError, "E03: ConfigurationMissingError\noperator_key"):
            self.start(environment="integ")
        self.host._setup_auxiliaries.assert_not_called()

    def test_prod_debug_stops_even_with_skip_validations(self):
        with self.assertRaisesRegex(ConfigurationValueError, "E04: ConfigurationValueError"):
            self.start(environment=" Prod ", operator_key="example", debug_mode=True, skip_validations=True)
        self.host._setup_auxiliaries.assert_not_called()
