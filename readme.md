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
- Keypad patterns: straight runs on the numeric keypad, such as 2580, 0852, 159 or 753
- Dates: birthdays and other calendar dates, written as 01011990, 19900101, 010190 or 01/01/1990
- Month and weekday names, such as January or Monday, including leetspeak spellings
