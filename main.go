// Command jsscanner автоматизирует конвейер:
//   1. Извлекает список JS-файлов сайта с помощью getJS (https://github.com/003random/getJS).
//   2. Скачивает найденные файлы в локальную директорию.
//   3. Запускает TruffleHog (режим filesystem) по этой директории для поиска секретов.
//
// Предполагается, что getJS и trufflehog уже установлены и доступны в PATH.
// Используются только пакеты стандартной библиотеки.
package main
 
import (
	"bufio"
	"crypto/sha1"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)
 
const (
	getJSBin      = "getJS"
	trufflehogBin = "trufflehog"
	concurrency   = 8
	httpTimeout   = 15 * time.Second
)
 
func main() {
	outDir := flag.String("out", "./jsscan-output", "директория для результатов")
	flag.Parse()
 
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "использование: jsscanner [-out DIR] <URL>")
		os.Exit(2)
	}
	targetURL := flag.Arg(0)
 
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		log.Fatalf("не удалось создать директорию результатов %q: %v", *outDir, err)
	}
 
	urlsFile := filepath.Join(*outDir, "js-urls.txt")
	jsDir := filepath.Join(*outDir, "js")
	reportFile := filepath.Join(*outDir, "trufflehog-report.jsonl")
 
	// ---------- 1. getJS ----------
	if err := runGetJS(targetURL, urlsFile); err != nil {
		log.Fatalf("этап getJS завершился ошибкой: %v", err)
	}
 
	urls, err := readLines(urlsFile)
	if err != nil {
		log.Fatalf("не удалось прочитать список URL %q: %v", urlsFile, err)
	}
	urls = dedupe(urls)
	if len(urls) == 0 {
		log.Fatalf("getJS не нашёл ни одного JS-файла — дальше сканировать нечего")
	}
	log.Printf("getJS нашёл %d уникальных JS-файлов", len(urls))
 
	// ---------- 2. скачивание ----------
	if err := os.MkdirAll(jsDir, 0o755); err != nil {
		log.Fatalf("не удалось создать директорию %q: %v", jsDir, err)
	}
	ok, fail := downloadAll(urls, jsDir)
	log.Printf("скачивание завершено: успешно %d, с ошибкой %d", ok, fail)
	if ok == 0 {
		log.Fatalf("ни один файл не скачался, сканировать нечего")
	}
 
	// ---------- 3. TruffleHog ----------
	findings, err := runTruffleHog(jsDir, reportFile)
	if err != nil {
		log.Fatalf("этап trufflehog завершился ошибкой: %v", err)
	}
	printSummary(findings, reportFile)
}
 
// ---------- этап 1: getJS ----------
 
func runGetJS(targetURL, outputFile string) error {
	args := []string{"--url", targetURL, "--complete", "--output", outputFile}
	log.Printf("запуск: %s %s", getJSBin, strings.Join(args, " "))
 
	cmd := exec.Command(getJSBin, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
 
func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
 
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		lines = append(lines, line)
	}
	return lines, sc.Err()
}
 
func dedupe(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
 
// ---------- этап 2: скачивание ----------
 
// localFileName строит безопасное и (почти наверняка) уникальное имя файла
// на диске из произвольного URL: <basename>-<sha1(url)[:10]>.<ext>
func localFileName(rawURL string) string {
	base := "file.js"
	if u, err := url.Parse(rawURL); err == nil {
		if b := filepath.Base(u.Path); b != "." && b != "/" && b != "" {
			base = b
		}
	}
	base = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			return r
		default:
			return '_'
		}
	}, base)
	if !strings.HasSuffix(strings.ToLower(base), ".js") {
		base += ".js"
	}
 
	sum := sha1.Sum([]byte(rawURL))
	hash := fmt.Sprintf("%x", sum)[:10]
 
	ext := filepath.Ext(base)
	name := strings.TrimSuffix(base, ext)
	return fmt.Sprintf("%s-%s%s", name, hash, ext)
}
 
type downloadJob struct {
	url  string
	dest string
}
 
func downloadAll(urls []string, jsDir string) (ok, fail int) {
	client := &http.Client{Timeout: httpTimeout}
 
	// сохраняем сопоставление файл -> исходный URL для последующего разбора
	mapFile, err := os.Create(filepath.Join(jsDir, "..", "url-map.tsv"))
	var mapMu sync.Mutex
	if err != nil {
		log.Printf("предупреждение: не удалось создать url-map.tsv: %v", err)
	} else {
		defer mapFile.Close()
	}
 
	jobs := make(chan downloadJob)
	var wg sync.WaitGroup
	var mu sync.Mutex
 
	worker := func() {
		defer wg.Done()
		for j := range jobs {
			if err := downloadOne(client, j.url, j.dest); err != nil {
				log.Printf("ошибка скачивания %s: %v", j.url, err)
				mu.Lock()
				fail++
				mu.Unlock()
				continue
			}
			mu.Lock()
			ok++
			mu.Unlock()
			if mapFile != nil {
				mapMu.Lock()
				fmt.Fprintf(mapFile, "%s\t%s\n", filepath.Base(j.dest), j.url)
				mapMu.Unlock()
			}
		}
	}
 
	wg.Add(concurrency)
	for i := 0; i < concurrency; i++ {
		go worker()
	}
 
	for _, u := range urls {
		jobs <- downloadJob{url: u, dest: filepath.Join(jsDir, localFileName(u))}
	}
	close(jobs)
	wg.Wait()
	return ok, fail
}
 
func downloadOne(client *http.Client, rawURL, dest string) error {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "jsscanner/1.0 (+source-scanner)")
 
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
 
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("статус %s", resp.Status)
	}
 
	tmp := dest + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dest)
}
 
// ---------- этап 3: TruffleHog ----------
 
// trufflehogFinding — минимальный набор полей из JSONL-вывода trufflehog,
// нужный только для сводки; полный отчёт в любом случае сохраняется на диск.
type trufflehogFinding struct {
	DetectorName   string `json:"DetectorName"`
	Verified       bool   `json:"Verified"`
	SourceMetadata struct {
		Data struct {
			Filesystem struct {
				File string `json:"file"`
			} `json:"Filesystem"`
		} `json:"Data"`
	} `json:"SourceMetadata"`
}
 
func runTruffleHog(scanDir, reportFile string) ([]trufflehogFinding, error) {
	args := []string{"filesystem", scanDir, "--json", "--no-update"}
	log.Printf("запуск: %s %s", trufflehogBin, strings.Join(args, " "))
 
	cmd := exec.Command(trufflehogBin, args...)
	cmd.Stderr = os.Stderr
 
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
 
	out, err := os.Create(reportFile)
	if err != nil {
		return nil, err
	}
	defer out.Close()
 
	if err := cmd.Start(); err != nil {
		return nil, err
	}
 
	var findings []trufflehogFinding
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		fmt.Fprintln(out, line)
 
		var f trufflehogFinding
		if err := json.Unmarshal([]byte(line), &f); err == nil && f.DetectorName != "" {
			findings = append(findings, f)
		}
	}
	scanErr := sc.Err()
 
	// trufflehog возвращает ненулевой код завершения, если найдены секреты —
	// это ожидаемое поведение, а не ошибка запуска.
	waitErr := cmd.Wait()
	if _, isExit := waitErr.(*exec.ExitError); waitErr != nil && !isExit {
		return findings, fmt.Errorf("не удалось запустить trufflehog: %w", waitErr)
	}
	if scanErr != nil {
		return findings, fmt.Errorf("ошибка чтения вывода trufflehog: %w", scanErr)
	}
	return findings, nil
}
 
func printSummary(findings []trufflehogFinding, reportFile string) {
	if len(findings) == 0 {
		log.Printf("TruffleHog не нашёл секретов. Полный (пустой) отчёт: %s", reportFile)
		return
	}
 
	verified := 0
	byDetector := map[string]int{}
	for _, f := range findings {
		byDetector[f.DetectorName]++
		if f.Verified {
			verified++
		}
	}
 
	fmt.Println()
	fmt.Println("=== Сводка TruffleHog ===")
	fmt.Printf("Всего находок: %d (подтверждено/verified: %d)\n", len(findings), verified)
	fmt.Println("По детекторам:")
	type kv struct {
		k string
		v int
	}
	var rows []kv
	for k, v := range byDetector {
		rows = append(rows, kv{k, v})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].v > rows[j].v })
	for _, r := range rows {
		fmt.Printf("  %-30s %d\n", r.k, r.v)
	}
	fmt.Printf("Полный отчёт (JSONL): %s\n", reportFile)
}