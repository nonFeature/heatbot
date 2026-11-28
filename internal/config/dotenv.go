package config

import (
	"bufio"
	"errors"
	"io/fs"
	"os"
	"strings"
)

// loadDotEnv читает KEY=VALUE из файла и выставляет их в окружение.
// Уже заданные переменные не перетираются: реальное окружение главнее файла.
// Возвращает число разобранных пар — по нему видно, прочитался ли файл вообще.
func loadDotEnv(path string) (int, error) {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	defer file.Close()

	loaded := 0
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		// UTF-8 BOM из блокнота/редактора не должен попадать в имя первой переменной.
		line := strings.TrimPrefix(scanner.Text(), "\ufeff")
		key, value, ok := parseDotEnvLine(line)
		if !ok {
			continue
		}
		loaded++
		if _, exists := os.LookupEnv(key); exists {
			continue
		}
		if err := os.Setenv(key, value); err != nil {
			return loaded, err
		}
	}
	return loaded, scanner.Err()
}

// parseDotEnvLine разбирает одну строку: комментарии, export, кавычки.
func parseDotEnvLine(raw string) (string, string, bool) {
	line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
	if line == "" || strings.HasPrefix(line, "#") {
		return "", "", false
	}
	line = strings.TrimPrefix(line, "export ")
	eq := strings.IndexByte(line, '=')
	if eq <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(line[:eq])
	if key == "" {
		return "", "", false
	}
	value := strings.TrimSpace(line[eq+1:])

	switch {
	case len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"':
		value = unescapeDoubleQuoted(value[1 : len(value)-1])
	case len(value) >= 2 && value[0] == '\'' && value[len(value)-1] == '\'':
		value = value[1 : len(value)-1]
	default:
		// Комментарий после значения: KEY=value # comment
		if hash := strings.Index(value, " #"); hash >= 0 {
			value = strings.TrimSpace(value[:hash])
		}
	}
	return key, value, true
}

func unescapeDoubleQuoted(s string) string {
	replacer := strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\"`, `"`, `\\`, `\`)
	return replacer.Replace(s)
}
