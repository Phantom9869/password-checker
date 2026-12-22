# Password Strength Checker
A Python CLI tool that evaluates password strength.

## Usage
```
python3 password_checker.py
```
The password is hidden as you type. Press Ctrl-C or Ctrl-D to quit.

## Tests
```
python3 -m pytest -q
```

## Concepts Demonstrated
- Input validation
- Regex pattern matching
- Basic authentication security principles
- Common-password blocklist, including simple decorations like a trailing year or `!`, leetspeak, and the word typed backwards
- Keyboard patterns: runs along a row and vertical runs down a column (e.g. 1qaz, 2wsx)

