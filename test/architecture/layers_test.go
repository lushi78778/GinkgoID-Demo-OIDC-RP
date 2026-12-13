package architecture

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestLayerImports 只检查产品代码。集成测试允许跨层准备数据库和模拟服务。
func TestLayerImports(t *testing.T) {
	root := "../../src/internal"
	blocked := map[string][]string{
		"router":     {"service", "dao"},
		"controller": {"dao"},
		"service":    {"controller", "router"},
		"dao":        {"service", "controller", "router"},
		"model":      {"dao", "service", "controller", "router"},
	}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		layer, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			name, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if (layer == "controller" || layer == "router") && (name == "database/sql" || name == "modernc.org/sqlite") {
				t.Errorf("%s 直接访问数据库 %s", path, name)
			}
			for _, other := range blocked[layer] {
				if strings.Contains(name+"/", "/src/internal/"+other+"/") {
					t.Errorf("%s 不应依赖 %s", path, name)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
