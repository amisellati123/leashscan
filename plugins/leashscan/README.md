# leashscan for Claude Code

Check a project for accidentally exposed credentials, risky MCP server settings, broad agent permissions and hidden instructions. Findings indicate possible exposure. The scanner cannot establish which files an agent actually read.

## Installation

Use Python 3.9 or newer and Claude Code. With pipx installed, run these commands in your terminal.

```sh
pipx install leashscan
leashscan --version
claude plugin marketplace add amisellati123/leashscan
claude plugin install leashscan@leashscan
```

## Usage

Open the intended project in Claude Code and ask “Use leashscan to check this project only. Explain the findings without changing files.”

To review results locally without an AI assistant, run `leashscan .` in the project directory. Add `--home` only when you want additional checks of user-level configuration and credential locations. Check for incomplete-scan warnings before interpreting the grade.

## Security and privacy

The scanner runs locally and reads files in scope. Package installation may use the network. An AI assistant can process scan output according to its own data settings. Keep reports private, including file paths and excerpts.

The skill instructs the assistant to ask before editing, treat decoded text as untrusted, and leave credential rotation to you. Its SSH directory example is a proposed deny rule to restrict file access. It does not grant access. Review every proposed change.

See [SECURITY.md](SECURITY.md) for security reporting and the [repository](https://github.com/amisellati123/leashscan) for the full CLI reference.
