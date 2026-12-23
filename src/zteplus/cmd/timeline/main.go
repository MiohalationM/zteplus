// Command timeline verifies an exported timeline on a separate computer.
// It never connects to a device or executes operations from an archive.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"zteplus/internal/timeline"
)

const usage = "用法：timeline [-after 上次检查点] [-save 新检查点] [-events] 导出文件.json"

var errFile = errors.New("无法读取有效的本机普通文件")
var errSave = errors.New("无法独占保存检查点，请选用新的本机文件名")

func decode(path string, limit int64, out any) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 2 || info.Size() > limit {
		return errFile
	}
	f, err := os.Open(path)
	if err != nil {
		return errFile
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return errFile
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != info.Size() {
		return errFile
	}
	// Accept whitespace, but require the exported v1 field order and spelling.
	// This also excludes duplicate fields, aliases, null checks and hidden data.
	var compact bytes.Buffer
	if json.Compact(&compact, data) != nil || json.Unmarshal(data, out) != nil {
		return timeline.ErrIntegrity
	}
	reencoded, err := json.Marshal(out)
	if err != nil || !bytes.Equal(compact.Bytes(), reencoded) {
		return timeline.ErrIntegrity
	}
	return nil
}

func save(path string, cp timeline.Checkpoint) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return errSave
	}
	if json.NewEncoder(f).Encode(cp) != nil || f.Sync() != nil {
		_ = f.Close()
		return errSave
	}
	if f.Close() != nil {
		return errSave
	}
	return nil
}

func run(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("timeline", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	previous := flags.String("after", "", "")
	dest := flags.String("save", "", "")
	events := flags.Bool("events", false, "")
	if flags.Parse(args) != nil || flags.NArg() != 1 {
		return errors.New(usage)
	}
	invalid := false
	flags.Visit(func(f *flag.Flag) {
		if f.Value.String() == "" {
			invalid = true
		}
	})
	if invalid {
		return errors.New(usage)
	}
	var seen timeline.Checkpoint
	if *previous != "" {
		if err := decode(*previous, 1024, &seen); err != nil {
			return err
		}
		if len(seen.Epoch) != 32 || len(seen.Digest) != 64 {
			return timeline.ErrIntegrity
		}
	}
	var a timeline.Archive
	if err := decode(flags.Arg(0), 1<<20, &a); err != nil {
		return err
	}
	cp, err := timeline.VerifyAfter(a, seen)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if *previous == "" {
		fmt.Fprintln(&buf, "已核验本次导出的内部一致性，未与外部检查点比对。")
	} else {
		fmt.Fprintf(&buf, "与上次检查点一致，新增 %d 条。\n", cp.Seq-seen.Seq)
	}
	fmt.Fprintf(&buf, "保留 %d 条，已淘汰 %d 条，末次序号 %d。\n", a.Count, a.Dropped, cp.Seq)
	if *events {
		for _, e := range a.Entries {
			var b timeline.Body
			if json.Unmarshal(e.Raw, &b) != nil {
				return timeline.ErrIntegrity
			}
			if b.Seq <= seen.Seq {
				continue
			}
			fmt.Fprintf(&buf, "#%d +%dms %s %s %s %s %s", b.Seq, b.ElapsedMS, b.ClockState, b.WallTime, b.OperationID, b.Kind, b.Result)
			if b.ParentSeq > 0 {
				fmt.Fprintf(&buf, " ← #%d", b.ParentSeq)
			}
			fmt.Fprintln(&buf)
		}
	}
	if _, err = buf.WriteTo(out); err != nil {
		return err
	}
	if *dest != "" {
		return save(*dest, cp)
	}
	return nil
}
func main() {
	if len(os.Args) == 2 && (os.Args[1] == "-h" || os.Args[1] == "--help") {
		fmt.Println(usage)
		return
	}
	if err := run(os.Args[1:], os.Stdout); err != nil {
		switch {
		case errors.Is(err, timeline.ErrIntegrity):
			fmt.Fprintln(os.Stderr, "文件格式、内容或摘要链校验失败。")
		case errors.Is(err, timeline.ErrGap):
			fmt.Fprintln(os.Stderr, "检查点与保留范围没有衔接。请按顺序补入中间导出，或另存新的起点。")
		case errors.Is(err, timeline.ErrEpoch):
			fmt.Fprintln(os.Stderr, "宿主运行期不同。请核对设备与重启记录，分别保存。")
		default:
			fmt.Fprintln(os.Stderr, err)
		}
		os.Exit(1)
	}
}
