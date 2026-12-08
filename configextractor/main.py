"""Main module for ConfigExtractor library."""

import inspect
import re as regex
import tempfile
from collections import defaultdict
from contextlib import contextmanager
from logging import Logger, getLogger
from traceback import format_exc
from types import ModuleType
from typing import Callable, Dict, Iterator, List, Tuple
from urllib.parse import urlparse

import cart
from maco import utils, yara
from multiprocess import Manager, Process
from multiprocess.managers import ListProxy

from configextractor.frameworks import CAPE, MACO, MWCP
from configextractor.frameworks.base import Extractor, Framework

IMPORT_TIMEOUT = 300  # 5 minutes


def import_extractors(
    root_directory: str,
    scanner_source: str,
    extractor_module_callback: Callable[[ModuleType, str], None],
    logger: Logger,
    create_venv: bool,
    enable_venv_cache: bool,
    skip_install: bool,
    exceptions: ListProxy,
):
    """Import extractors from a directory.

    Args:
      root_directory (str): Root directory to import extractors from
      scanner_source (str): Scanner YARA sources to find extractors from a certain framework
      extractor_module_callback (Callable[[ModuleType, str], None]):
        Callback function to call when an possible extractor module is found
      logger (Logger): Logger to use
      create_venv (bool): Whether to create a virtual environment for the extractor
      enable_venv_cache (bool): Whether to enable caching when constructing virtual environments
      skip_install (bool): Whether to skip installing dependencies
      exceptions (ListProxy): List to store exceptions in
    """
    try:
        utils.import_extractors(
            extractor_module_callback=extractor_module_callback,
            root_directory=root_directory,
            scanner_source=scanner_source,
            logger=logger,
            create_venv=create_venv,
            skip_install=skip_install,
            enable_venv_cache=enable_venv_cache,
        )
    except Exception:
        exceptions.append(format_exc())


class ConfigExtractor:
    """Main class for ConfigExtractor.

    Attributes:
        parsers (Dict[str, Extractor]): Extractors to run
        yara (yara.Rules): YARA rules to run to determine which extractors to run
        log (Logger): Logger to use
        FRAMEWORK_LIBRARY_MAPPING (Dict[str, Framework]): Mapping of framework names to framework classes
    """

    def __init__(
        self,
        parsers_dirs: List[str],
        logger: Logger = None,
        parser_blocklist: List[str] = None,
        create_venv: bool = False,
        enable_venv_cache: bool = True,
        framework_classes: List[Framework] = None,
        skip_install: bool = False,
        import_timeout: int = None,
    ) -> None:
        """Initialize ConfigExtractor.

        Args:
          parsers_dirs (List[str]): List of directories containing parsers
          logger (Logger): Logger to use
          parser_blocklist (List[str]): List of regex patterns to block parsers
          create_venv (bool): Create venvs whenever you encounter a requirements.txt file during scanning
          enable_venv_cache (bool): Enable caching when constructing virtual environments
          framework_classes (List[Framework]): List of framework classes to use
          skip_install (bool): Skip installing dependencies for extractors
          import_timeout (int): The timeout applied to the extractor import subprocess

        Raises:
            Exception: If an exception occurs while importing extractors
        """
        if parser_blocklist is None:
            parser_blocklist = []
        if framework_classes is None:
            framework_classes = [MACO, MWCP, CAPE]
        if import_timeout is None:
            # Use global default
            import_timeout = IMPORT_TIMEOUT
        if not logger:
            logger = getLogger()
        self.log = logger
        self.FRAMEWORK_LIBRARY_MAPPING: Dict[str, Framework] = {
            fw_cls.__name__: fw_cls(self.log) for fw_cls in framework_classes
        }

        self.parsers: Dict[str, Extractor] = dict()
        block_regex = regex.compile("|".join(parser_blocklist)) if parser_blocklist else None
        scanner_source = "\n".join([fw_class.yara_rule for fw_class in self.FRAMEWORK_LIBRARY_MAPPING.values()])
        with Manager() as manager:
            parsers = manager.dict()
            exceptions = manager.list()

            def extractor_module_callback(module: object, venv: str):
                """Callback function to call when an extractor module is found.

                Args:
                  module (object): Python module to check if it's an extractor
                  venv (str): Virtual environment to associate with the extractor
                """
                # Check to see if we're blocking this potential extractor
                for fw_name, fw_class in self.FRAMEWORK_LIBRARY_MAPPING.items():
                    if fw_name == "CAPE" and fw_class.validate(module):
                        # In CAPE's case, we just need to validate if the module loaded contains "extract_config"
                        members = [("", module)]
                    else:
                        # Inspect the variables within the module to find the extractor class
                        members = inspect.getmembers(module, predicate=fw_class.validate)

                    for _, member in members:
                        module_id = module.__name__
                        if member.__name__ != module.__name__:
                            # Account for the possibility of multiple extractor classes within the same module
                            module_id = f"{module.__name__}.{member.__name__}"

                        with open(module.__file__, "r") as fp:
                            if fw_name == "CAPE":
                                # In the case of CAPE, we want to ensure the definition of `extract_config` is in the
                                # file we're looking at (not something that was imported in externally)
                                if "\ndef extract_config" not in fp.read():
                                    # Definition of function is not in this file
                                    continue
                            else:
                                class_name = module_id.rsplit(".", 1)[-1]
                                if f"class {class_name}" not in fp.read():
                                    # Class found is not in this file
                                    continue

                        if module_id.startswith("src."):
                            # Cleanup `src` from module_id
                            module_id = module_id[4:]

                        if block_regex and block_regex.match(module_id):
                            return

                        parsers[module_id] = dict(
                            id=module_id,
                            framework=fw_name,
                            module_path=module.__file__,
                            venv=venv,
                            **fw_class.extract_metadata_from_module(member),
                        )

            # Launch importing extractors as separate processes
            processes = []
            for parsers_dir in parsers_dirs:
                p = Process(
                    target=import_extractors,
                    args=(
                        parsers_dir,
                        scanner_source,
                        extractor_module_callback,
                        logger,
                        create_venv,
                        enable_venv_cache,
                        skip_install,
                        exceptions,
                    ),
                )
                processes.append(p)
                p.start()

            # Wait for all the processes to terminate
            for p in processes:
                p.join(timeout=import_timeout)

            # Terminate any import processes that exceeded the timeout
            for p in processes:
                if p.is_alive():
                    logger.warning(f"Import process {p.pid} exceeded {import_timeout}s timeout, terminating...")
                    p.terminate()
                    p.join(5)
                    if p.is_alive():
                        logger.warning(f"Import process {p.pid} did not terminate gracefully, killing...")
                        p.kill()
                        p.join(1)
                p.close()

            exceptions = list(exceptions)
            if exceptions:
                raise Exception(f"Exception occurred while importing extractors: {exceptions}")

            self.parsers = {id: Extractor(**extractor_kwargs) for id, extractor_kwargs in dict(parsers).items()}

        self.yara = yara.compile(
            sources={name: extractor.rule for name, extractor in self.parsers.items() if extractor.rule}
        )
        for fw_name in self.FRAMEWORK_LIBRARY_MAPPING:
            self.log.debug(
                f"# of YARA-dependent parsers under {fw_name}: "
                f"{len([p for p in self.parsers.values() if p.rule and p.framework == fw_name])}"
            )
            self.log.debug(
                f"# of YARA-independent parsers under {fw_name}: "
                f"{len([p for p in self.parsers.values() if not p.rule and p.framework == fw_name])}"
            )
        if parser_blocklist:
            self.log.info(f"Ignoring output from the following parsers matching: {parser_blocklist}")

    def get_details(self, extractor: Extractor) -> Dict[str, str]:
        """Get details about a parser.

        Args:
          extractor (Extractor): Extractor to get details about

        Returns:
            (Dict[str, str]): A mapping containing information about the extractor

        """
        fw_cls = self.FRAMEWORK_LIBRARY_MAPPING[extractor.framework]

        # Extract details about parser
        return {
            "framework": extractor.framework,
            "classification": fw_cls.__class__.get_classification(extractor),
            "name": fw_cls.__class__.get_name(extractor),
            "path": extractor.module_path,
            "id": extractor.id,
        }

    def finalize(self, results: List[dict]):
        """Finalize the results.

        Args:
          results (List[dict]): Results of the parsers
        """
        # Ensure schemes/protocol are present in HTTP configurations
        for config in results:
            config = config.get("config", {})
            for network_conn in config.get("http", []):
                network_conn.setdefault("protocol", "http")
                # Ensure protocol is lowercased
                network_conn["protocol"] = network_conn["protocol"].lower()
                uri: str = network_conn.get("uri")
                if uri and not uri.startswith(network_conn["protocol"]):
                    # Ensure URI starts with protocol
                    network_conn["uri"] = uri = f"{network_conn['protocol']}://{uri}"
                # Parse the URI and fill in missing sections where possible
                parsed_uri = urlparse(uri)
                for part in ["username", "password", "hostname", "port", "path", "query", "fragment"]:
                    value = network_conn.get(part, getattr(parsed_uri, part))
                    if value:
                        network_conn[part] = value

    @contextmanager
    def _prepare_run(
        self, sample: str, parser_blocklist: List[str] = None
    ) -> Iterator[Tuple[str, Dict[str, Dict[Extractor, List[yara.Match]]]]]:
        """Prepare a sample for analysis and determine which parsers should run on it.

        The prepared copy of the sample is deleted when the context exits.

        Args:
          sample (str): Path to the sample to run the parsers on
          parser_blocklist (List[str]): List of regex patterns to block parsers. Defaults to None.

        Yields:
            (Tuple[str, Dict[str, Dict[Extractor, List[yara.Match]]]]): Path to the staged sample and the parsers to
              run on it, grouped by framework

        """
        if parser_blocklist is None:
            parser_blocklist = []

        parsers_to_run = defaultdict(lambda: defaultdict(list))
        block_regex = regex.compile("|".join(parser_blocklist)) if parser_blocklist else None

        with tempfile.NamedTemporaryFile() as sample_copy:
            # Make a copy of the sample that will be cleaned up after analysis is complete
            with open(sample, "rb") as fp:
                buf = fp.read()

            if cart.is_cart(buf):
                # Uncart file to temporary location for analysis
                cart.unpack_file(sample, sample_copy.name)
            else:
                # Make a copy of the file to the temporary location
                sample_copy.write(buf)
                sample_copy.flush()

            # Get YARA-dependent parsers that should run based on match
            for yara_match in self.yara.match(sample_copy.name):
                # Retrieve relevant parser information
                extractor = self.parsers[yara_match.namespace]
                if block_regex and block_regex.match(extractor.id):
                    self.log.info(f"Blocking {extractor.id} based on passed blocklist regex list")
                    continue
                # Pass in yara.Match objects since some framework can leverage it
                parsers_to_run[extractor.framework][extractor].append(yara_match)

            # Add standalone parsers that should run on any file
            for parser in [p for p in self.parsers.values() if not p.rule]:
                if block_regex and block_regex.match(parser.id):
                    self.log.info(f"Blocking {parser.id} based on passed blocklist regex list")
                    continue
                parsers_to_run[parser.framework][parser].extend([])

            yield sample_copy.name, parsers_to_run

    def run_parsers(self, sample: str, parser_blocklist: List[str] = None, timeout: int = 30) -> Dict[str, List[dict]]:
        """Run parsers on a sample.

        Args:
          sample (str): Path to the sample to run the parsers on
          parser_blocklist (List[str]): List of regex patterns to block parsers. Defaults to None.
          timeout (int): How long to wait for each parser to complete. Defaults to 30 seconds.

        Returns:
            (Dict[str, List[dict]]): Results from the parsers across different frameworks

        """
        with self._prepare_run(sample, parser_blocklist) as (sample_path, parsers_to_run):

            def _run_parsers(framework, parser_list):
                result = self.FRAMEWORK_LIBRARY_MAPPING[framework].run(sample_path, parser_list, timeout)
                self.finalize(result)
                if result:
                    results[framework] = result

            with Manager() as manager:
                results = manager.dict()
                processes = [
                    Process(target=_run_parsers, args=(framework, parser_list))
                    for framework, parser_list in parsers_to_run.items()
                    if parser_list
                ]

                for process in processes:
                    process.start()

                for process in processes:
                    process.join(timeout=timeout)

                return dict(results)

    def iter_parsers(
        self, sample: str, parser_blocklist: List[str] = None, timeout: int = 30
    ) -> Iterator[Tuple[str, dict]]:
        """Run parsers on a sample, yielding each result as soon as its parser completes.

        Parsers run one at a time, so breaking out of the loop stops any remaining parsers from running.

        Args:
          sample (str): Path to the sample to run the parsers on
          parser_blocklist (List[str]): List of regex patterns to block parsers. Defaults to None.
          timeout (int): How long to wait for each parser to complete. Defaults to 30 seconds.

        Yields:
            (Tuple[str, dict]): The framework name and a single parser result

        """
        with self._prepare_run(sample, parser_blocklist) as (sample_path, parsers_to_run):
            for framework, parser_list in parsers_to_run.items():
                if parser_list:
                    self.log.debug(
                        f"Running the following under the {framework} framework with YARA: "
                        + f"{[p.id for p in parser_list]}"
                    )
                    for result in self.FRAMEWORK_LIBRARY_MAPPING[framework].iter_run(sample_path, parser_list, timeout):
                        self.finalize([result])
                        yield framework, result
