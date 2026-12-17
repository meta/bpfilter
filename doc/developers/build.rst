Build, test, and debug
======================

Use this guide to configure a source checkout, build bpfilter, and verify a change. See :doc:`philosophy` for development principles and :doc:`contributing` for submission requirements.

.. _development-prerequisites:

Pre-requisites
--------------

Running bpfilter requires Linux 6.6 or newer and libbpf 1.2 or newer. The project supports Fedora 40 and newer, CentOS Stream 9 and newer, and Ubuntu 24.04 and newer.

To build the library and CLI, install CMake 3.20 or newer, Make or Ninja, C and C++ compilers, ``pkg-config``, the libbpf development files, Flex, and Bison. Install Git for version information from a checkout. The build also uses Clang with BPF target support, ``xxd``, and ``sed`` to compile and embed the BPF stubs, even if GCC compiles the library and CLI.

For Fedora or Ubuntu, use the ``fedora-*.Dockerfile`` or ``ubuntu-*.Dockerfile`` for your version in the `CI image definitions <https://github.com/meta/bpfilter/tree/main/.github>`_, which show the packages and setup steps that CI uses. For CentOS Stream, see the ``BuildRequires`` in ``tools/rpm/bpfilter.spec`` and the EPEL chroots in ``.github/workflows/package.yaml``.

.. list-table::
   :header-rows: 1
   :widths: 24 76

   * - Task
     - Dependencies
   * - Unit and end-to-end tests
     - CMocka. Network tests also use system tools such as ``ip``, ``ping``, ``unshare``, and ``bpftool``. Some tests use Python and Scapy.
   * - Code checks
     - ClangFormat, Clang-Tidy, Include What You Use, and optional ``ast-grep``. CMake registers the ast-grep checks when it finds the executable.
   * - Fuzzing
     - Clang with libFuzzer and the matching compiler runtime.
   * - Coverage
     - LCOV, ``genhtml``, and a coverage data reader compatible with the compiler that produced the data.
   * - Documentation
     - Doxygen and Sphinx. Breathe, Furo, and LinuxDoc must be available to the Python interpreter that runs Sphinx.
   * - Benchmarks
     - Google Benchmark and the libgit2 development files.
   * - Kernel tests
     - See :doc:`tests` for the kernel checkout, build tools, and VM setup.

The experimental Nix flake provides a development shell with ``nix develop``. Use the CMake commands below from that shell. The supported Nix development workflow excludes ``doc``. The package produced by ``nix build`` disables tests and documentation.

Configure
---------

From the root of the source checkout, configure a debug build to get debug symbols and enable ASan and UBSan. CMake defaults to an optimized release build when you omit ``CMAKE_BUILD_TYPE`` in a new build directory.

.. code-block:: shell

    cmake -S . -B build -DCMAKE_BUILD_TYPE=debug

``-S`` selects the source directory. ``-B`` selects the build directory. To choose a generator, add ``-G Ninja`` or ``-G "Unix Makefiles"`` when you configure a new build directory. Use a fresh directory to change generator or compiler.

CMake finds the dependencies for the features you enable. For example, to configure only the library and CLI, turn off tests and documentation.

.. code-block:: shell

    cmake -S . -B build -DWITH_TESTS=OFF -DWITH_DOCS=OFF

.. list-table::
   :header-rows: 1
   :widths: 31 16 53

   * - Setting
     - Default
     - Effect
   * - ``CMAKE_BUILD_TYPE``
     - ``release``
     - Choose ``release`` or ``debug``.
   * - ``CMAKE_INSTALL_PREFIX``
     - CMake default
     - Installation prefix. Set it at configure time so the generated ``bpfilter.pc`` uses the same prefix.
   * - ``WITH_DOCS``
     - ``ON``
     - Enable the documentation target, which includes coverage and benchmark reports if available.
   * - ``WITH_TESTS``
     - ``ON``
     - Default for each unset ``WITH_TESTS_*`` option.
   * - ``WITH_TESTS_UNIT``
     - ``WITH_TESTS``
     - Enable unit tests.
   * - ``WITH_TESTS_E2E``
     - ``WITH_TESTS``
     - Enable end-to-end tests.
   * - ``WITH_TESTS_INTEGRATION``
     - ``WITH_TESTS``
     - Enable integration tests.
   * - ``WITH_TESTS_FUZZING``
     - ``WITH_TESTS``
     - Enable the fuzzing targets.
   * - ``WITH_TESTS_CHECKS``
     - ``WITH_TESTS``
     - Enable code checks and the formatter target.
   * - ``WITH_TESTS_BENCHMARKS``
     - ``WITH_TESTS``
     - Enable benchmarks.
   * - ``TESTS_E2E_KERNEL_PATH``
     - Empty
     - Path to a Linux stable Git clone for kernel tests. Also enable ``WITH_TESTS_E2E``. See :doc:`tests` for setup.
   * - ``ENABLE_COVERAGE``
     - ``OFF``
     - Instrument the build and enable the ``coverage`` target.

Set options with ``-D``. To enable only the unit tests, use ``-DWITH_TESTS=OFF -DWITH_TESTS_UNIT=ON``. Each explicit ``WITH_TESTS_*`` setting overrides ``WITH_TESTS`` and stays in the CMake cache. Use ``-UWITH_TESTS_UNIT`` to clear that override.

Use these commands to inspect the cache and list targets.

.. code-block:: shell

    # List common cache entries without reconfiguring.
    cmake -N -L build

    # Include advanced cache entries and their help text.
    cmake -N -LAH build

    # List the targets available in the build directory.
    cmake --build build --target help

Build
-----

The default target builds the library and CLI.

.. code-block:: shell

    cmake --build build
    build/output/sbin/bfcli --version

To build one target, pass its name to ``--target``.

.. list-table::
   :header-rows: 1
   :widths: 31 69

   * - Target
     - Output
   * - ``libbpfilter``
     - Shared library in ``output/lib``.
   * - ``bfcli``
     - Executable in ``output/sbin`` and its library dependency.
   * - ``doc``
     - HTML in ``doc/html``. Doxygen provides API data, and Sphinx renders the documentation. Enable ``WITH_DOCS`` to build it.
   * - ``unit_bin``, ``e2e_bin``, ``fuzz_parser``, ``benchmark_bin``
     - Binaries for the enabled test or benchmark group. The corresponding targets under Test build these as needed.

For example, build HTML documentation with ``cmake --build build --target doc`` and open ``build/doc/html/index.html``.

The build tree also contains ``output/lib/pkgconfig/bpfilter.pc`` and ``compile_commands.json``. The code checks use that compilation database automatically. To see the commands the build executes, use ``cmake --build build --verbose``.

CMake takes the version from Git in a checkout or from the version metadata in a GitHub or ``git archive`` tarball. A clean checkout at ``v0.8.0`` reports ``0.8.0``. CMake appends ``-<short-commit>`` for a clean, untagged commit and ``-<short-commit>*`` for a dirty checkout, even when the commit is tagged. If CMake cannot obtain a version, it uses ``0.0.0``.

To test a private install, set the prefix at configure time, then build and install. Use the prefix's library directory in ``LD_LIBRARY_PATH`` when running the installed CLI. For a client build, add the directory containing the installed ``bpfilter.pc`` to ``PKG_CONFIG_PATH``.

.. code-block:: shell

    cmake -S . -B build -DCMAKE_INSTALL_PREFIX="$PWD/install"
    cmake --build build
    cmake --install build

Test
----

Choose a target for what you want to run. The ``unit`` target runs the unit suite, ``test`` runs the configured CTest suites except fuzzing, and ``benchmark`` runs the benchmark suite.

.. code-block:: shell

    cmake --build build --target unit
    cmake --build build --target test
    cmake --build build --target benchmark

The suite targets are ``unit``, ``e2e``, ``integration``, ``check``, and ``kernel``. Use ``fuzzing_quick`` for a 60-second parser run or ``fuzzing`` for an indefinite run. Use ``coverage`` after running tests in a build configured with ``ENABLE_COVERAGE``. The ``fixstyle`` target applies ClangFormat to the sources.

See :doc:`tests` for selecting individual tests, required privileges, kernel setup, coverage, and benchmark workflows.

Debugging and tooling
---------------------

Work from the first failing step.

- **Configure.** Check the CMake summary and cache. If a dependency is missing, install it or turn off the feature that requires it.
- **Compile.** Rebuild with ``cmake --build build --verbose``. If Clang rejects the BPF target, check ``clang --print-targets`` for ``bpf``. Select a Clang that supports BPF with ``-DCLANG_BIN:FILEPATH=/path/to/clang``. Use ``pkg-config --modversion libbpf`` to check the library version.
- **Run or test.** Reproduce the failure with the CLI from your build directory. Use a debug build and keep the first sanitizer report. LeakSanitizer can fail under a debugger or a restricted runner. To check for leaks, rerun in an environment that permits process inspection.

Debug the CLI
~~~~~~~~~~~~~

Start with a dry run to isolate parsing and validation. This command works as a regular user and leaves kernel state untouched. It reports ``--dry-run used, ruleset not applied`` after successful validation.

.. code-block:: shell

    build/output/sbin/bfcli --verbose debug ruleset set --dry-run \
        --from-str 'chain example BF_HOOK_XDP ACCEPT rule ip4.daddr eq 192.0.2.1 DROP'
    gdb --args build/output/sbin/bfcli --version

In GDB, use ``break main`` and ``run`` to stop at the CLI entry point. For other logging options, including generated bytecode, see :doc:`../usage/reference/bfcli`.

Inspect loaded BPF programs
~~~~~~~~~~~~~~~~~~~~~~~~~~~

Check the same BPF filesystem that the CLI used. By default, bpfilter pins objects under ``/sys/fs/bpf/bpfilter``. If you set ``--bpffs-path``, use that path instead. An attached chain pins its link (``bf_link``) and, for Netfilter, its extra link (``bf_link_extra``). A chain that is not attached pins only its program (``bf_prog``). Query the ruleset and find the pins.

.. code-block:: shell

    sudo build/output/sbin/bfcli ruleset get --no-set-content
    sudo find /sys/fs/bpf/bpfilter \
        \( -name bf_link -o -name bf_link_extra -o -name bf_prog \) -print

For a ``bf_link`` pin, set ``link_pin`` to its path and read the ID of the program it attaches. For a ``bf_prog`` pin, replace ``id "$program_id"`` with ``pinned <path>`` in the commands below.

.. code-block:: shell

    program_id=$(sudo bpftool -j link show pinned "$link_pin" | jq '.prog_id')

Use the ID to identify the program and inspect its instructions. The ``map_ids`` of the program are the maps of the chain: none of them is pinned.

.. code-block:: shell

    sudo bpftool prog show id "$program_id"
    sudo bpftool prog dump xlated id "$program_id"
    sudo bpftool map dump id <map id>

For the meaning of pinned and attached state, see :doc:`../usage/explanation/lifecycle`.

Review a change with an AI agent
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Give the agent the failing command, the expected result, and the relevant output. Choose a project skill that matches the evidence you want to review.

- Use ``$review`` in Codex or ``/review`` in Claude Code to review local commits. Use browser comments to ask the agent to investigate a changed line or verify a fix.
- Use ``$review-doc`` or ``/review-doc`` to inspect rendered documentation and comment on the affected text or code.
- Use ``$review-pr`` or ``/review-pr`` with a GitHub pull request number or URL. Inspect the reported CI results and specialist findings in the workflow canvas.

Use the relevant build or test command to verify any proposed fix.

.. _development-build-documentation:

Fix a missing Sphinx extension
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

If Sphinx cannot import ``linuxdoc.rstFlatTable``, install its dependencies in a virtual environment and configure CMake to use that environment's ``sphinx-build``.

.. code-block:: shell

    python3 -m venv .venv-docs
    .venv-docs/bin/python -m pip install sphinx breathe furo linuxdoc
    cmake -S . -B build -DSPHINX_BIN:FILEPATH="$PWD/.venv-docs/bin/sphinx-build"
    cmake --build build --target doc

Repository tools
~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 32 68

   * - Path
     - Purpose
   * - ``tools/asroot``
     - Runs a command as root through ``sudo`` when needed. Privileged tests and benchmarks call this wrapper themselves.
   * - ``tools/perfrec``
     - Records stack profiles with Linux ``perf``. It can also export text for Firefox Profiler. Use ``tools/perfrec --help`` for options.
   * - ``tools/getkhdrs``
     - Reads ``compile_commands.json`` to find the Linux user-space API headers a build uses. It copies those headers and their dependencies to the destination you give it.
   * - `tools/review/review <https://github.com/meta/bpfilter/blob/main/tools/review/commits/README.md>`__
     - Opens local commits or rendered documentation in a browser. Use it to comment on diffs, commit messages, or selected text in a page.
   * - `tools/review/review-pr <https://github.com/meta/bpfilter/blob/main/tools/review/README.md>`__
     - Reviews a GitHub pull request using existing CI results and runs specialists for the affected behavior. The optional web canvas shows progress and findings.
   * - `tools/review/review-html <https://github.com/meta/bpfilter/blob/main/tools/review/review-html.md>`__
     - Captures local HTML at desktop and mobile widths and generates automated feedback on the initial render. It can show its steps in the same web canvas.
   * - ``tools/bfoptimizer/``
     - Automates BPF optimization and benchmarking. It needs a clean checkout and can create commits. See ``tools/bfoptimizer/README.rst`` for setup.
   * - ``tools/cmake/``
     - Contains CMake helpers for version detection, the configuration summary, and generating the embedded BPF stubs. CMake invokes these as part of configuration and build.
   * - ``tools/bpfilter*.tape``
     - VHS scripts for recording the light and dark documentation demos. The main tape documents the recording commands.
   * - ``tools/release-data`` and ``tools/release-notes-template.md``
     - Collect release metadata and supply the release notes format. The ``release-notes`` skill uses both to draft release notes. Follow :doc:`release` for the release process.

Packaging
---------

``tools/rpm/bpfilter.spec`` defines the Fedora and EPEL packages. Packit builds RPMs in Copr for upstream pull requests on x86_64 and aarch64. The Package workflow builds RPMs on both architectures when a change lands on ``main``.

For a local RPM build, use the ``tools/rpm/mock-build`` wrapper with a chroot, such as ``tools/rpm/mock-build fedora-rawhide-x86_64``. It archives ``HEAD``, uses the latest reachable tag for the version, and prints the directory containing the packages and logs.

See :doc:`release` for the authoritative packaging and release workflow, including how Packit imports a published release into Fedora dist-git.
