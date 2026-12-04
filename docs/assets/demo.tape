# Records docs/assets/demo.gif with https://github.com/charmbracelet/vhs
#
#   cargo build --release && vhs docs/assets/demo.tape
#
# The scans are real: what the GIF shows is what the endpoints answered that day.
# The window is sized to the longest scene; GitHub shows images up to 830
# pixels wide, so wider recordings are scaled down and the text gets small.

Output docs/assets/demo.gif

Set Shell "bash"
Set FontSize 14
Set Width 830
Set Height 568
Set Padding 16
Set TypingSpeed 50ms
Set Theme "GitHub Dark"

Hide
Type "export PATH=$PWD/target/release:$PATH PS1='$ ' && cd tests/fixtures/sample && clear"
Enter
Show

# One company, two answers: post-quantum over SSH, classical over HTTPS.
Type "y2q cloudflare.com github.com ssh://github.com"
Sleep 400ms
Enter
Sleep 10s

Hide
Type "clear"
Enter
Show

# Server settings: the line, and how to fix it.
Type "y2q deploy"
Sleep 400ms
Enter
Sleep 9s
