from abc import ABC, abstractmethod
from typing import TypedDict, NotRequired
import subprocess
import logging
import hashlib

class ConfidentialComputeConfig(TypedDict):
    operator_key: str
    environment: str
    uid_instance_id_prefix: str
    skip_validations: NotRequired[bool]
    debug_mode: NotRequired[bool]

class ConfidentialComputeStartupError(Exception):
    def __init__(self, error_name, provider, extra_message=None):
        urls = {
            "EC2": "https://unifiedid.com/docs/guides/operator-guide-aws-marketplace#uid2-operator-error-codes",
            "AZR": "https://unifiedid.com/docs/guides/operator-guide-azure-enclave#uid2-operator-error-codes",
            "GCP": "https://unifiedid.com/docs/guides/operator-private-gcp-confidential-space#uid2-operator-error-codes",
        }
        url = urls.get(provider)
        super().__init__(f"{error_name}\n" + (extra_message if extra_message else "") + f"\nVisit {url} for more details")

class InstanceProfileMissingError(ConfidentialComputeStartupError):
    def __init__(self, cls, message = None):
        super().__init__(error_name=f"E01: {self.__class__.__name__}", provider=cls, extra_message=message)

class OperatorKeyNotFoundError(ConfidentialComputeStartupError):
    def __init__(self, cls, message = None):
        super().__init__(error_name=f"E02: {self.__class__.__name__}", provider=cls, extra_message=message)

class ConfigurationMissingError(ConfidentialComputeStartupError):
    def __init__(self, cls, missing_keys):
        super().__init__(error_name=f"E03: {self.__class__.__name__}", provider=cls, extra_message=', '.join(missing_keys))

class ConfigurationValueError(ConfidentialComputeStartupError):
    def __init__(self, cls, config_key = None):
        super().__init__(error_name=f"E04: {self.__class__.__name__} " , provider=cls, extra_message=config_key)

class OperatorKeyPermissionError(ConfidentialComputeStartupError):
    def __init__(self, cls, message = None):
        super().__init__(error_name=f"E08: {self.__class__.__name__}", provider=cls, extra_message=message)

class ConfidentialCompute(ABC):

    def __init__(self):
        self.configs: ConfidentialComputeConfig = {}

    def validate_configuration(self):
        required_keys = ConfidentialComputeConfig.__required_keys__
        missing_keys = sorted(key for key in required_keys if self.configs.get(key) is None)
        if missing_keys:
            raise ConfigurationMissingError(self.__class__.__name__, missing_keys)
        
        if self.configs.get("debug_mode") and str(self.configs["environment"]).strip().lower() == "prod":
            raise ConfigurationValueError(self.__class__.__name__, "debug_mode")

        logging.info("Completed static validation of confidential compute config values")
        
    @abstractmethod
    def _set_confidential_config(self, secret_identifier: str) -> None:
        """
        Set ConfidentialComputeConfig
        """
        pass

    @abstractmethod
    def _setup_auxiliaries(self) -> None:
        """ Sets up auxiliary processes required for confidential computing. """
        pass

    @abstractmethod
    def _validate_auxiliaries(self) -> None:
        """ Validates auxiliary services are running."""
        pass

    @abstractmethod
    def run_compute(self) -> None:
        """ Runs confidential computing."""
        pass

    def get_uid_instance_id(self, identifier, version):
        logging.info(f"Generating UID Indentifier for {identifier} running version: {version}")
        identifier_hash = hashlib.sha256(identifier.encode()).hexdigest()[:6]
        cloud_provider = self.__class__.__name__.lower()
        uid_instance_id = f"{cloud_provider}-{identifier_hash}-{version}"
        logging.info(f"Generated and using uid_instance_id: {uid_instance_id}")
        return uid_instance_id

    @staticmethod
    def run_command(command, separate_process=False, stdout=None, stderr=None):
        logging.info(f"Running command: {' '.join(command)}")
        try:
            if separate_process:
                subprocess.Popen(command, stdout=stdout, stderr=stderr)
            else:
                subprocess.run(command, check=True, stdout=stdout, stderr=stderr)

        except Exception as e:
            logging.error(f"Failed to run command: {e}", exc_info=True)
            raise RuntimeError (f"Failed to start {' '.join(command)} ")
