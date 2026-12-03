# Records docs/assets/demo.gif with https://github.com/charmbracelet/vhs
#
#   cargo build --release && vhs docs/assets/demo.tape
#
# The scans are real: what the GIF shows is what the endpoints answered that day.

Output docs/assets/demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 940
Set Height 760
Set Padding 18
Set TypingSpeed 55ms
Set Theme "GitHub Dark"

Hide
Type "export PATH=$PWD/target/release:$PATH PS1='$ ' && cd tests/fixtures/sample && clear"
Enter
Show

Type "y2q github.com"
Sleep 400ms
Enter
Sleep 7s

Hide
Type "clear"
Enter
Show
Type "y2q cloudflare.com github.com ssh://github.com"
Sleep 400ms
Enter
Sleep 6s

Hide
Type "clear"
Enter
Show
Type "y2q deploy"
Sleep 400ms
Enter
Sleep 7s
