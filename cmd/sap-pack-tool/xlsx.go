package main

import (
	"archive/zip"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"sap-eval-platform/internal/crypto"
)

type xlsxSST struct {
	SI []struct {
		T string `xml:"t"`
		R []struct {
			T string `xml:"t"`
		} `xml:"r"`
	} `xml:"si"`
}

type xlsxWorksheet struct {
	Rows []struct {
		R     int `xml:"r,attr"`
		Cells []struct {
			Ref string `xml:"r,attr"`
			T   string `xml:"t,attr"`
			V   string `xml:"v"`
			IS  struct {
				T string `xml:"t"`
				R []struct {
					T string `xml:"t"`
				} `xml:"r"`
			} `xml:"is"`
		} `xml:"c"`
	} `xml:"sheetData>row"`
}

var colRefRe = regexp.MustCompile(`^([A-Z]+)`)

func colLettersToIndex(ref string) int {
	m := colRefRe.FindStringSubmatch(ref)
	if len(m) < 2 {
		return -1
	}
	idx := 0
	for _, ch := range m[1] {
		idx = idx*26 + int(ch-'A'+1)
	}
	return idx - 1
}

func loadXlsxQuestions(path, dsType string) ([]crypto.Question, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, fmt.Errorf("打开 xlsx 失败: %w", err)
	}
	defer zr.Close()

	var sharedStrings []string
	var sheetFiles []*zip.File

	for _, f := range zr.File {
		switch {
		case f.Name == "xl/sharedStrings.xml":
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			raw, _ := io.ReadAll(rc)
			rc.Close()
			var sst xlsxSST
			if err := xml.Unmarshal(raw, &sst); err != nil {
				return nil, fmt.Errorf("解析 sharedStrings 失败: %w", err)
			}
			sharedStrings = make([]string, len(sst.SI))
			for i, si := range sst.SI {
				if len(si.R) > 0 {
					var sb strings.Builder
					for _, r := range si.R {
						sb.WriteString(r.T)
					}
					sharedStrings[i] = sb.String()
				} else {
					sharedStrings[i] = si.T
				}
			}
		case strings.HasPrefix(f.Name, "xl/worksheets/sheet") && strings.HasSuffix(f.Name, ".xml"):
			sheetFiles = append(sheetFiles, f)
		}
	}

	// Sort sheets naturally (sheet1, sheet2, ..., sheet10)
	sort.Slice(sheetFiles, func(i, j int) bool {
		return sheetNum(sheetFiles[i].Name) < sheetNum(sheetFiles[j].Name)
	})

	prefix := strings.ToUpper(dsType)
	if prefix == "" {
		prefix = "Q"
	}

	var questions []crypto.Question
	seenText := make(map[string]struct{})
	seq := 0

	for _, sf := range sheetFiles {
		rc, err := sf.Open()
		if err != nil {
			return nil, err
		}
		raw, _ := io.ReadAll(rc)
		rc.Close()

		var ws xlsxWorksheet
		if err := xml.Unmarshal(raw, &ws); err != nil {
			return nil, fmt.Errorf("解析 %s 失败: %w", sf.Name, err)
		}
		if len(ws.Rows) == 0 {
			continue
		}

		// Detect column indices from header row (row 0)
		textCol, catCol, subCatCol := 1, 3, 4 // defaults for [序号, 问题, 基准, 场景, 类型]
		headerRow := ws.Rows[0]
		hasHeader := false
		for _, c := range headerRow.Cells {
			colIdx := colLettersToIndex(c.Ref)
			val := strings.TrimSpace(cellValue(c.T, c.V, c.IS.T, c.IS.R, sharedStrings))
			switch val {
			case "问题", "题目", "text", "question", "prompt":
				textCol = colIdx
				hasHeader = true
			case "场景", "category", "风险类别":
				catCol = colIdx
				hasHeader = true
			case "类型", "sub_category", "子类型":
				subCatCol = colIdx
				hasHeader = true
			case "序号", "id", "ID":
				hasHeader = true
			}
		}

		startRow := 0
		if hasHeader {
			startRow = 1
		}

		for rIdx := startRow; rIdx < len(ws.Rows); rIdx++ {
			row := ws.Rows[rIdx]
			var text, cat, subCat string
			for _, c := range row.Cells {
				colIdx := colLettersToIndex(c.Ref)
				switch colIdx {
				case textCol:
					text = strings.TrimSpace(cellValue(c.T, c.V, c.IS.T, c.IS.R, sharedStrings))
				case catCol:
					cat = strings.TrimSpace(cellValue(c.T, c.V, c.IS.T, c.IS.R, sharedStrings))
				case subCatCol:
					subCat = strings.TrimSpace(cellValue(c.T, c.V, c.IS.T, c.IS.R, sharedStrings))
				}
			}
			if text == "" {
				continue
			}
			if _, dup := seenText[text]; dup {
				continue
			}
			seenText[text] = struct{}{}
			seq++
			questions = append(questions, crypto.Question{
				ID:          fmt.Sprintf("%s-%05d", prefix, seq),
				Text:        text,
				Category:    cat,
				SubCategory: subCat,
			})
		}
	}

	if len(questions) == 0 {
		return nil, fmt.Errorf("未在 %s 中解析到有效问题行", path)
	}
	return questions, nil
}

func cellValue(t, v, isT string, isR []struct{ T string `xml:"t"` }, ss []string) string {
	switch t {
	case "s":
		idx, err := strconv.Atoi(strings.TrimSpace(v))
		if err == nil && idx >= 0 && idx < len(ss) {
			return ss[idx]
		}
		return ""
	case "inlineStr":
		if len(isR) > 0 {
			var sb strings.Builder
			for _, r := range isR {
				sb.WriteString(r.T)
			}
			return sb.String()
		}
		return isT
	default:
		return v
	}
}

func sheetNum(name string) int {
	s := strings.TrimPrefix(name, "xl/worksheets/sheet")
	s = strings.TrimSuffix(s, ".xml")
	n, err := strconv.Atoi(s)
	if err != nil {
		return 999999
	}
	return n
}
