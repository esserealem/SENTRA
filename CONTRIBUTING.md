# Contributing to SENTRA

Thank you for your interest in contributing to SENTRA (Security Event & Threat Risk Analytics).

SENTRA is an educational cybersecurity analytics project designed to demonstrate security event processing, alert detection, event correlation, and investigation workflows. Contributions that improve its accuracy, reliability, documentation, and usability are welcome.

## 1. Before Contributing

Before making changes:

- Read the project [README](README.md) to understand its architecture and scope.
- Check existing issues and pull requests to avoid duplicating work.
- For significant changes, open an issue first to discuss the proposed approach.
- Keep contributions aligned with SENTRA's educational and portfolio purpose.

## 2. What You Can Contribute

Contributions may include:

- Bug fixes and improvements to existing functionality.
- Improvements to event classification and detection logic.
- SQL schema, query, and data-processing optimizations.
- Additional automated tests.
- Documentation corrections and technical explanations.
- Dashboard usability and visualization improvements.
- Improvements to CI workflows and development tooling.

## 3. Development Guidelines

Please follow these guidelines when modifying the project:

- Keep changes focused and explain their purpose.
- Follow the existing project structure and coding conventions.
- Use clear, descriptive names for variables, functions, and files.
- Avoid introducing unnecessary dependencies.
- Do not commit credentials, API keys, passwords, or other secrets.
- Do not introduce real personal, organizational, or confidential security data.
- Use synthetic or appropriately sanitized data for demonstrations and tests.
- Document changes that affect the project's architecture or expected behavior.

## 4. Security and Detection Logic

SENTRA is an educational demonstration, not a production-ready SIEM or an autonomous incident-response system.

When modifying detection or correlation logic:

- Explain the security rationale behind the change.
- Avoid presenting heuristic detections as confirmed security incidents.
- Preserve traceability between source events, generated alerts, and investigation evidence.
- Include test cases for new detection conditions and relevant edge cases.
- Document known limitations and potential false positives.

All generated alerts should remain subject to human investigation and validation.

## 5. Testing

Before submitting a pull request:

1. Run the existing automated test suite.
2. Confirm that your changes do not break existing functionality.
3. Add or update tests when introducing new behavior.
4. Verify that the demonstration pipeline runs successfully when your changes affect it.

Include relevant test results in your pull request description.

## 6. Pull Request Process

To submit a contribution:

1. Fork the repository.
2. Create a separate branch for your changes.

   ```bash
   git checkout -b feature/your-change
   ```

3. Implement and test your changes.
4. Commit using a clear and descriptive message.

   ```bash
   git commit -m "Add: describe your change"
   ```

5. Push your branch to your fork.

   ```bash
   git push origin feature/your-change
   ```

6. Open a pull request against the `main` branch of the original repository.

Your pull request should include:

- A clear description of the changes.
- The reason for making the changes.
- Relevant testing performed.
- Screenshots or sample outputs when applicable.
- Any known limitations or potential impact.

## 7. Reporting Bugs and Suggesting Features

When opening an issue, provide as much relevant information as possible.

For bug reports, include:

- A concise description of the problem.
- Steps to reproduce the issue.
- Expected behavior.
- Actual behavior.
- Relevant error messages or screenshots.
- Your environment, where applicable.

For feature requests, explain the proposed functionality, its intended use, and how it aligns with SENTRA's project scope.

## 8. Responsible Disclosure

If you discover a security vulnerability involving this repository or its development infrastructure, do not publish sensitive exploit details, credentials, or private information in a public issue.

Contact the repository maintainer privately through an appropriate GitHub communication channel.

## 9. License

By submitting a contribution, you agree that your contribution may be distributed under the license governing this repository.

Please review the repository's [LICENSE](LICENSE) file before contributing.

---

Thank you for helping improve SENTRA.
