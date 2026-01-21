# Contributing to MEGATRON

We welcome contributions from the community! Here's how you can help.

## Getting Started

1. Fork the repository
2. Clone your fork:
   ```bash
   git clone https://github.com/your-username/MEGATRON.git
   cd MEGATRON
   ```
3. Create a virtual environment:
   ```bash
   python -m venv .venv
   .venv\Scripts\activate  # Windows
   source .venv/bin/activate  # Linux/macOS
   ```
4. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Making Changes

1. Create a feature branch:
   ```bash
   git checkout -b feature/your-feature-name
   ```
2. Make your changes
3. Test thoroughly:
   ```bash
   python megatron.py -f "test_scans" -r
   python main_gui.py
   ```
4. Commit with clear messages:
   ```bash
   git commit -m "Add: clear description of changes"
   ```
5. Push to your fork:
   ```bash
   git push origin feature/your-feature-name
   ```
6. Create a Pull Request with:
   - Clear description of changes
   - Reference to any related issues
   - Testing confirmation

## Code Style

- Follow PEP 8 conventions
- Use meaningful variable names
- Add comments for complex logic
- Keep functions focused and modular

## Reporting Issues

- Check existing issues first
- Provide clear reproduction steps
- Include Python version and OS
- Attach error logs if relevant

## Types of Contributions

### Bug Fixes
- Fix issues in existing code
- Update tests
- Document the fix

### New Features
- Add detection methods
- Integrate new APIs
- Improve UI/UX
- Enhance documentation

### Improvements
- Code optimization
- Better error handling
- Performance improvements
- Documentation enhancements

## Areas We Need Help

- [ ] Additional threat intelligence APIs
- [ ] Dynamic sandbox integration
- [ ] HTML report generation
- [ ] SIEM integration
- [ ] Performance optimization
- [ ] Additional test samples

## Code Review Process

All pull requests undergo review for:
- Code quality and style
- Functionality correctness
- Performance impact
- Security considerations
- Test coverage

## Questions?

- Open a GitHub Discussion
- Check existing documentation
- Review test samples for usage examples

Thank you for contributing to MEGATRON! 🎉
