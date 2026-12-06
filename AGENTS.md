# bpfilter agents guidelines

## Working on bpfilter

- Read the [development philosophy](doc/developers/philosophy.rst) for project principles and [module overview](doc/developers/modules/index.rst) for codebase structure.
- Use the [build guide](doc/developers/build.rst) for requirements and commands. Use the [test guide](doc/developers/tests.rst) to select tests and generate coverage reports.
- Follow the [style guide](doc/developers/style.rst) for coding conventions and commit messages. Use the [memory guide](doc/developers/memory.rst) for ownership and cleanup rules. The permitted short identifiers are defined in [.clang-tidy](.clang-tidy).
- Follow the [contribution guide](doc/developers/contributing.rst) for pull requests and AI disclosure. Omit AI attribution from commit messages.

Cover at least 70% of new lines and 100% of new functions.

## Review and delegation

For code review, follow the [review guide](doc/developers/agents/review/index.rst) unless the caller supplies a review workflow.

For development that needs specialist input, name the specialist and its instruction file. Give it the intended behavior, affected entry points, and a focused question. Specify which files it owns when delegating edits.

## Communication

Write for system and network developers. Describe issues in terms of code and observable behavior. Call a change a regression when it worsens existing behavior.
