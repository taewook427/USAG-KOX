// test800a : USAG-KOX BaseUI
package BaseUI

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"image/color"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"

	_ "golang.org/x/image/bmp"
	_ "golang.org/x/image/webp"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/k-atusa/USAG-Lib/Bencode"
	"github.com/k-atusa/USAG-Lib/Bencrypt"
	"github.com/k-atusa/USAG-Lib/Opsec"
	"github.com/ncruces/zenity"
	"github.com/taewook427/USAG-KOX/TP1"
)

// ===== theme =====
var FyneSize float32 = 1.0

type U1Theme struct{}

func (m U1Theme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	if name == theme.ColorNameForeground { // change only foreground color
		if variant == theme.VariantDark {
			return color.White
		}
		return color.Black
	}
	if name == theme.ColorNameDisabled { // disabled text color
		if variant == theme.VariantDark {
			return color.RGBA{R: 200, G: 200, B: 200, A: 255}
		}
		return color.RGBA{R: 80, G: 80, B: 80, A: 255}
	}
	return theme.DefaultTheme().Color(name, variant)
}

func (m U1Theme) Font(s fyne.TextStyle) fyne.Resource     { return theme.DefaultTheme().Font(s) }
func (m U1Theme) Icon(n fyne.ThemeIconName) fyne.Resource { return theme.DefaultTheme().Icon(n) }
func (m U1Theme) Size(n fyne.ThemeSizeName) float32       { return theme.DefaultTheme().Size(n) * FyneSize }

// ===== zenity selection =====
var ZenNames []string = []string{"All", "Document", "Image", "Video", "Audio", "Archive", "Data"}
var ZenTypes [][]string = [][]string{
	{"*"},
	{"*.txt", "*.md", "*.pdf", "*.docx", "*.pptx", "*.xlsx", "*.odt", "*.odp", "*.ods"},
	{"*.jpg", "*.png", "*.webp", "*.avif", "*.jpeg", "*.svg", "*.gif", "*.bmp", "*.ico"},
	{"*.mp4", "*.mkv", "*.webm", "*.mov", "*.avi", "*.wmv"},
	{"*.mp3", "*.m4a", "*.ogg", "*.opus", "*.flac", "*.wav"},
	{"*.zip", "*.7z", "*.rar", "*.tar", "*.xz", "*.gz", "*.bz2", "*.zst"},
	{"*.txt", "*.md", "*.csv", "*.json", "*.xml", "*.yml", "*.yaml"},
}

func zenityFilters() []zenity.FileFilter {
	var filters []zenity.FileFilter
	for i, name := range ZenNames {
		filters = append(filters, zenity.FileFilter{
			Name:     name,
			Patterns: ZenTypes[i],
		})
	}
	return filters
}

func ZenityFile(title string) (res string, err error) {
	if title == "" {
		title = "Select File"
	}
	res, err = zenity.SelectFile(zenity.Title(title), zenity.FileFilters(zenityFilters()))
	if res == "" {
		err = errors.New("selection cancelled")
	}
	return res, err
}

func ZenityMultiFiles(title string) (res []string, err error) {
	if title == "" {
		title = "Select Files"
	}
	res, err = zenity.SelectFileMultiple(zenity.Title(title), zenity.FileFilters(zenityFilters()))
	if len(res) == 0 {
		err = errors.New("selection cancelled")
	}
	return res, err
}

func ZenityFolder(title string) (res string, err error) {
	if title == "" {
		title = "Select Folder"
	}
	res, err = zenity.SelectFile(zenity.Title(title), zenity.Directory())
	if res == "" {
		err = errors.New("selection cancelled")
	}
	return res, err
}

// ===== keyfile, keypair =====
var KFsize int = 4096

func SelectKF(lbl *widget.Label, keyPtr *[]byte, mask *Bencrypt.Masker) {
	var data []byte = nil
	name := "keyfile not selected"

	// 1. open file
	path, err := ZenityFile("Select Key")
	var f *os.File
	if err == nil {
		f, err = os.Open(path)
		if err == nil {
			defer f.Close()
		}
	}

	// 2. Read file (max bytes limit)
	if err == nil {
		buf := make([]byte, KFsize)
		n, _ := io.ReadFull(f, buf)
		data, name = buf[:n], filepath.Base(path)
	}

	// 3. Mask data, Update UI
	crcv := Opsec.Crc32(data)
	if mask != nil {
		temp, _ := mask.XOR(data)
		Bencrypt.Clear(data)
		data = temp
	}
	*keyPtr = data
	lbl.SetText(fmt.Sprintf("[%dB, %s] %s", len(data), crcv, name))
}

func ReceiveKF(w fyne.Window, lbl *widget.Label, portEnt *widget.Entry, keyPtr *[]byte, mask *Bencrypt.Masker) {
	// 1. Get IP Address
	ips, err := TP1.GetIPs(true)
	if err != nil {
		dialog.ShowError(err, w)
		return
	}
	port := "8001"
	var secret []byte
	if portEnt.Text != "" {
		parts := strings.Split(portEnt.Text, "/")
		if parts[0] != "" {
			port = parts[0]
		}
		if len(parts) > 1 {
			secret = Bencode.NormPW(parts[1])
			portEnt.SetText(parts[0] + "/") // remove secret
		}
	}
	for i, r := range ips {
		ips[i] = r + ":" + port
	}
	dialog.ShowInformation("IP Address", strings.Join(ips, "\n"), w)

	// 2. Receive KeyFile
	go func() {
		defer func() {
			if r := recover(); r != nil {
				os.WriteFile("panic-log.txt", fmt.Appendf(nil, "panic while BaseUI.ReceiveKF: %v", r), 0644)
			}
		}()

		// 2-1. Make TCP Socket
		sock := new(TP1.TCPsocket)
		err := sock.MakeListener(port)
		defer sock.Close()
		if err != nil {
			fyne.Do(func() { dialog.ShowError(err, w) })
			return
		}

		// 2-2. Accept Connection
		tp := new(TP1.TP1)
		defer func() { Bencrypt.Clear(tp.SharedS) }()
		tp.Init(0, true, true, secret, sock.Conn) // receiver does not need to set mode
		Bencrypt.Clear(secret)
		buf := new(bytes.Buffer)
		fromPub, toPub, _, err := tp.Receive(buf)
		data := buf.Bytes()
		if err != nil {
			fyne.Do(func() { dialog.ShowError(err, w) })
			return
		}

		// 3. Mask data, Update UI
		crcv := Opsec.Crc32(data)
		if mask != nil {
			temp, _ := mask.XOR(data)
			Bencrypt.Clear(data)
			data = temp
		}
		fyne.Do(func() {
			*keyPtr = data
			lbl.SetText(fmt.Sprintf("[%dB, %s] from %s to %s", len(data), crcv, Opsec.Crc32(fromPub), Opsec.Crc32(toPub)))
		})
	}()
}

func ChooseKF(lbl *widget.Label, keyPtr *[]byte, sel string, mp map[string][]byte, mask *Bencrypt.Masker) {
	data, ok := mp[sel]
	if !ok {
		return
	}
	crcv := Opsec.Crc32(data)
	if mask != nil {
		temp, _ := mask.XOR(data)
		crcv = Opsec.Crc32(temp)
		Bencrypt.Clear(temp)
	}
	*keyPtr = data // if mask is enabled, map data is already masked
	lbl.SetText(fmt.Sprintf("[%dB, %s] %s", len(data), crcv, sel))
}

func SelectPub(lbl *widget.Label, keyPtr *[]byte, basic []byte, mask *Bencrypt.Masker) {
	var data []byte = nil
	name := ""

	// 1. open file
	path, err := ZenityFile("Select Key")
	var f *os.File
	if err == nil {
		f, err = os.Open(path)
		if err == nil {
			defer f.Close()
		}
	}

	// 2. Read & Decode file
	if err == nil {
		data, err = io.ReadAll(f)
		if err == nil {
			if strings.Contains(string(data), "#") {
				data, err = Bencode.Decode64(string(data), "#") // "#" splitter
			} else {
				data, err = Bencode.Decode64(string(data), "") // no splitter
			}
		}
		if err == nil {
			name = filepath.Base(path)
			if mask != nil {
				temp, _ := mask.XOR(data)
				Bencrypt.Clear(data)
				data = temp
			}
		}
	}
	if err != nil {
		name = fmt.Sprintf("default (%.20s)", err.Error())
		data = basic // if mask is enabled, basic is already masked
	}

	// 3. Update UI
	crcv := Opsec.Crc32(data)
	if mask != nil {
		temp, _ := mask.XOR(data)
		crcv = Opsec.Crc32(temp)
		Bencrypt.Clear(temp)
	}
	*keyPtr = data
	lbl.SetText(fmt.Sprintf("[%dB, %s] %s", len(data), crcv, name))
}

func ReceivePub(w fyne.Window, lbl *widget.Label, portEnt *widget.Entry, keyPtr *[]byte, mask *Bencrypt.Masker) {
	// 1. Get IP Address
	ips, err := TP1.GetIPs(true)
	if err != nil {
		dialog.ShowError(err, w)
		return
	}
	port := "8001"
	var secret []byte // slice ownership goes inside TP1
	if portEnt.Text != "" {
		parts := strings.Split(portEnt.Text, "/")
		if parts[0] != "" {
			port = parts[0]
		}
		if len(parts) > 1 {
			secret = Bencode.NormPW(parts[1])
			portEnt.SetText(parts[0] + "/") // remove secret
		}
	}
	for i, r := range ips {
		ips[i] = r + ":" + port
	}
	dialog.ShowInformation("IP Address", strings.Join(ips, "\n"), w)

	// 2. Receive Pubkey
	go func() {
		defer func() {
			if r := recover(); r != nil {
				os.WriteFile("panic-log.txt", []byte(fmt.Sprintf("panic while BaseUI.ReceivePub: %v", r)), 0644)
			}
		}()

		// 2-1. Make TCP Socket
		sock := new(TP1.TCPsocket)
		err := sock.MakeListener(port)
		defer sock.Close()
		if err != nil {
			fyne.Do(func() { dialog.ShowError(err, w) })
			return
		}

		// 2-2. Accept Connection
		tp := new(TP1.TP1)
		defer func() { Bencrypt.Clear(tp.SharedS) }()
		tp.Init(0, true, true, secret, sock.Conn) // receiver does not need to set mode
		Bencrypt.Clear(secret)
		buf := new(bytes.Buffer)
		fromPub, toPub, _, err := tp.Receive(buf)
		data := buf.Bytes()
		if err != nil {
			fyne.Do(func() { dialog.ShowError(err, w) })
			return
		}

		// 3. Decode pubkey
		if strings.Contains(string(data), "#") {
			data, err = Bencode.Decode64(string(data), "#") // "#" splitter
		} else {
			data, err = Bencode.Decode64(string(data), "") // no splitter
		}
		if err != nil {
			fyne.Do(func() { dialog.ShowError(err, w) })
			return
		}

		// 4. Mask data, Update UI
		crcv := Opsec.Crc32(data)
		if mask != nil {
			temp, _ := mask.XOR(data)
			Bencrypt.Clear(data)
			data = temp
		}
		fyne.Do(func() {
			*keyPtr = data
			lbl.SetText(fmt.Sprintf("[%dB, %s] from %s to %s", len(data), crcv, Opsec.Crc32(fromPub), Opsec.Crc32(toPub)))
		})
	}()
}

// ===== File List Manager =====
func ListAddFile(l *widget.List, tgts *[]string) {
	defer l.Refresh()
	paths, err := ZenityMultiFiles("")
	if err != nil {
		return
	}
	for _, r := range paths {
		if slices.Contains(*tgts, r) {
			continue
		}
		*tgts = append(*tgts, r)
	}
}

func ListAddFolder(l *widget.List, tgts *[]string) {
	defer l.Refresh()
	path, err := ZenityFolder("")
	if err != nil {
		return
	}
	if slices.Contains(*tgts, path) {
		return
	}
	*tgts = append(*tgts, path)
}

func ListDelTgt(l *widget.List, tgts *[]string, idx int) {
	defer l.Refresh()
	if idx < 0 || idx > len(*tgts) {
		return
	}
	if idx == len(*tgts) {
		*tgts = make([]string, 0)
	} else {
		*tgts = append((*tgts)[:idx], (*tgts)[idx+1:]...)
	}
}

type MemView struct {
	Context string // for caller
	Window  fyne.Window
	Names   []string
	Data    map[string][]byte

	CurMode int // 0: image, 1: text, 2: binary
	CurIdx  int
	OnSave  func(string, []byte) // save callback

	svTxtOnly bool
	secure    bool
	txtlimit  int

	list    *widget.List
	content *fyne.Container
	modeBtn *widget.Button
	entry   *widget.Entry
}

func (v *MemView) Main(app fyne.App, title string, data map[string][]byte, onSave func(string, []byte), svTxtOnly bool, secure bool, txtlimit int) {
	v.Data = data
	v.OnSave = onSave
	v.Names = make([]string, 0, len(data))
	for k := range data {
		v.Names = append(v.Names, k)
	}
	sort.Strings(v.Names)

	v.svTxtOnly = svTxtOnly
	v.secure = secure
	if txtlimit <= 0 {
		v.txtlimit = 512 * 1024
	} else {
		v.txtlimit = txtlimit
	}

	v.Window = app.NewWindow(title)
	v.Fill()
	v.Window.Resize(fyne.NewSize(720*FyneSize, 480*FyneSize))
	v.Window.CenterOnScreen()
	v.Window.Show()
}

func (v *MemView) Fill() {
	// left listview
	v.list = widget.NewList(
		func() int { return len(v.Names) },
		func() fyne.CanvasObject {
			return widget.NewLabelWithStyle("Template", fyne.TextAlignLeading, fyne.TextStyle{})
		},
		func(i widget.ListItemID, o fyne.CanvasObject) { o.(*widget.Label).SetText(v.Names[i]) },
	)
	v.list.OnSelected = func(id widget.ListItemID) { v.refreshView(id, -1) }
	v.CurIdx = -1

	// lower buttons
	v.modeBtn = widget.NewButtonWithIcon("Mode: Auto", theme.ViewRefreshIcon(), func() {
		if v.CurIdx < 0 {
			return
		}
		v.refreshView(v.CurIdx, (v.CurMode+1)%3)
	})

	btnSave := widget.NewButtonWithIcon("Save", theme.DocumentSaveIcon(), func() {
		if v.CurIdx < 0 || v.OnSave == nil {
			return
		}
		if v.CurMode == 1 && v.entry != nil { // update data from text entry
			data := []byte(v.entry.Text)
			Bencrypt.Clear(v.Data[v.Names[v.CurIdx]])
			v.Data[v.Names[v.CurIdx]] = data
			v.OnSave(v.Names[v.CurIdx], data)
		} else if !v.svTxtOnly { // call save callback without changes
			v.OnSave(v.Names[v.CurIdx], v.Data[v.Names[v.CurIdx]])
		}
	})
	btnSave.Importance = widget.HighImportance

	v.Window.SetCloseIntercept(v.exitView)
	btnExit := widget.NewButtonWithIcon("Exit", theme.CancelIcon(), v.exitView)
	btnExit.Importance = widget.DangerImportance
	bottomBar := container.NewHBox(v.modeBtn, layout.NewSpacer(), btnSave, btnExit)

	// set layout
	v.content = container.NewStack(widget.NewLabelWithStyle("Select a file from the list", fyne.TextAlignCenter, fyne.TextStyle{Italic: true}))
	split := container.NewHSplit(v.list, container.NewScroll(v.content))
	split.Offset = 0.3
	mainLayout := container.NewBorder(nil, bottomBar, nil, nil, split)
	v.Window.SetContent(mainLayout)
}

func (v *MemView) refreshView(idx int, mode int) {
	// set curidx and curmode
	v.CurIdx = idx
	curName := v.Names[idx]
	if mode < 0 {
		ext := strings.ToLower(filepath.Ext(curName))
		switch ext {
		case ".jpg", ".png", ".webp", ".jpeg", ".gif", ".bmp":
			v.CurMode = 0 // image
		default:
			v.CurMode = 1 // text
		}
	} else {
		v.CurMode = mode
	}

	// set modeBtn text
	switch v.CurMode {
	case 0:
		v.modeBtn.SetText("Mode: Image")
	case 1:
		v.modeBtn.SetText("Mode: Text")
	case 2:
		v.modeBtn.SetText("Mode: Binary")
	default:
		v.modeBtn.SetText("Unknown")
	}

	// load data
	data := v.Data[curName]
	if len(data) == 0 { // nil and empty slice
		v.entry = nil
		v.content.Objects = []fyne.CanvasObject{widget.NewLabelWithStyle("(No Data)", fyne.TextAlignCenter, fyne.TextStyle{Bold: true})}
		v.content.Refresh()
		return
	}

	// set content by mode
	switch v.CurMode {
	case 0: // image
		v.entry = nil
		img := canvas.NewImageFromReader(bytes.NewReader(data), curName)
		img.FillMode = canvas.ImageFillContain
		v.content.Objects = []fyne.CanvasObject{img}

	case 1, 2: // text, binary
		if len(data) > v.txtlimit {
			v.entry = nil
			v.content.Objects = []fyne.CanvasObject{widget.NewLabelWithStyle("(Data size exceeds the limit)", fyne.TextAlignCenter, fyne.TextStyle{Bold: true})}
		} else {
			v.entry = widget.NewMultiLineEntry()
			v.entry.TextStyle = fyne.TextStyle{Monospace: true}
			if v.CurMode == 1 {
				v.entry.SetText(string(data))
			} else {
				v.entry.SetText(hex.Dump(data))
				v.entry.Disable() // hex dump is readonly
			}
			v.content.Objects = []fyne.CanvasObject{v.entry}
		}
		v.content.Refresh()

	default:
		v.entry = nil
		v.content.Objects = []fyne.CanvasObject{widget.NewLabelWithStyle("(Unknown Mode)", fyne.TextAlignCenter, fyne.TextStyle{Bold: true})}
		v.content.Refresh()
	}
	v.content.Refresh()
}

func (v *MemView) exitView() {
	v.Window.Close()
	if v.secure {
		clear(v.Names)
		for _, d := range v.Data {
			Bencrypt.Clear(d)
		}
		clear(v.Data)
		v.list, v.content, v.entry = nil, nil, nil
	}
}
