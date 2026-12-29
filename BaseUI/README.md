## BaseUI

테마, 파일 선택, 메모리 뷰어 등 GUI 기본 보조기능

Basic GUI addon functions such as theme, file selection, and memory viewer

#### Golang

```go
FyneSize float32
struct U1Theme

ZenNames []string
ZenTypes [][]string
func ZenityFile(title string) (res string, err error)
func ZenityMultiFiles(title string) (res []string, err error)
func ZenityFolder(title string) (res string, err error)

func SelectKF(lbl *widget.Label, keyPtr *[]byte, mask *Bencrypt.Masker)
func ReceiveKF(w fyne.Window, lbl *widget.Label, portEnt *widget.Entry, keyPtr *[]byte, mask *Bencrypt.Masker)
func ChooseKF(lbl *widget.Label, keyPtr *[]byte, sel string, mp map[string][]byte, mask *Bencrypt.Masker)
func SelectPub(lbl *widget.Label, keyPtr *[]byte, basic []byte, mask *Bencrypt.Masker)
func ReceivePub(w fyne.Window, lbl *widget.Label, portEnt *widget.Entry, keyPtr *[]byte, mask *Bencrypt.Masker)

func ListAddFile(l *widget.List, tgts *[]string)
func ListAddFolder(l *widget.List, tgts *[]string)
func ListDelTgt(l *widget.List, tgts *[]string, idx int)

struct MemView {
    Context string
    Names   []string
	Data    map[string][]byte
	CurMode int // 0: image, 1: text, 2: binary
	CurIdx  int
	OnSave  func(string, []byte)

    func Main(app fyne.App, title string, data map[string][]byte, onSave func(string, []byte), svTxtOnly bool, secure bool, txtlimit int)
}
```