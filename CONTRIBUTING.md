# Contributing to Chainge Kernel (Kotlin)

Thank you for your interest in contributing to the Chainge Kernel!

## Golden Rule

**All implementations must pass the golden vector tests.** These tests ensure byte-perfect compatibility across all platforms (Rust, Swift, TypeScript, Go, Python, Kotlin).

## Development Setup

1. Clone the repository:
   ```bash
   git clone https://github.com/ericyarmo/Chainge-Kernel.kotlin.git
   cd Chainge-Kernel.kotlin
   ```

2. Ensure you have JDK 17+ installed:
   ```bash
   java -version
   ```

3. Run the tests:
   ```bash
   ./gradlew test
   ```

## Code Style

- Follow Kotlin coding conventions
- Use meaningful variable names
- Keep functions focused and small
- Add KDoc comments for public APIs

## Making Changes

1. Create a feature branch
2. Make your changes
3. Ensure all tests pass: `./gradlew test`
4. Submit a pull request

## Testing

Before submitting:

```bash
# Run all tests
./gradlew test

# Check the test report
open build/reports/tests/test/index.html
```

All 14 tests must pass:
- 12 unit tests
- 2 golden vector tests (covering 10 vectors)

## Critical Invariants

1. **Deterministic signatures**: Same inputs must produce identical signatures
2. **Canonical CBOR**: Key ordering must match specification
3. **Domain separation**: Signing and ID computation use different prefixes
4. **Ref normalization**: Refs must be sorted and deduplicated

## Questions?

Open an issue on GitHub.
