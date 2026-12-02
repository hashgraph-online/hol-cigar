use super::declarations;

fn names(text: &str) -> Vec<String> {
    declarations(text).into_iter().collect()
}

#[test]
fn keeps_the_original_keyword_declarations() {
    assert_eq!(
        names("def parse_header(value):\n    async def fetch(url):\nclass Loader:\n"),
        ["fetch", "loader", "parse_header"]
    );
    assert_eq!(
        names("pub(crate) fn resolve_target() {}\npub struct Graph;\ntrait Store {}\nenum Kind {}"),
        ["graph", "kind", "resolve_target", "store"]
    );
    assert_eq!(
        names("export default function render() {}\nexport interface Props {}"),
        ["props", "render"]
    );
}

#[test]
fn go_functions_methods_and_types() {
    let text = "func NewServer(addr string) *Server {\n\
                func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {\n\
                func Map[T any](xs []T) []T {\n\
                type Server struct {\n\
                type Handler interface {\n";
    assert_eq!(
        names(text),
        ["handler", "map", "newserver", "servehttp", "server"]
    );
    // The receiver variable is not the declared name.
    assert!(!declarations("func (s *Server) Close() error {").contains("s"));
}

#[test]
fn rust_impls_types_and_modules() {
    let text = "impl Graph {\n\
                impl<T: Clone> fmt::Display for Wrapper<T> {\n\
                pub type Result<T> = std::result::Result<T, Error>;\n\
                pub(crate) mod select;\n\
                macro_rules! ensure {\n";
    assert_eq!(
        names(text),
        ["display", "ensure", "graph", "result", "select", "wrapper"]
    );
}

#[test]
fn javascript_and_typescript_function_bindings() {
    let text = "export const createStore = (reducer) => {\n\
                const handler = async (req: Request): Promise<Response> => {\n\
                let parse = function (text) {\n\
                export const toId = value => String(value);\n\
                  onClick: () => setOpen(true),\n\
                  validate: function (input) {\n\
                export type Props = { id: string };\n\
                export default class App extends Component {\n";
    assert_eq!(
        names(text),
        [
            "app",
            "createstore",
            "handler",
            "onclick",
            "parse",
            "props",
            "toid",
            "validate"
        ]
    );
}

#[test]
fn ordinary_assignments_and_calls_declare_nothing() {
    let text = "const ids = items.map(item => item.id);\n\
                result = (a || b).filter(x => x);\n\
                const limit = 10;\n\
                if (ready) {\n\
                } else if (other) {\n\
                for (const item of items) {\n\
                describe('store', () => {\n\
                app.get('/', (req, res) => {\n\
                return render(view) {\n\
                x == y\n\
                # the type of this value\n";
    assert_eq!(names(text), Vec::<String>::new());
    // A module constant is a definition callers look up, unlike a script's `const ids`.
    assert_eq!(names("pub const MAX_ITEMS: usize = 64;\n"), ["max_items"]);
}

#[test]
fn brace_language_methods() {
    let text = "  public static void main(String[] args) {\n\
                  async loadUser(id: string): Promise<User> {\n\
                  private int computeTotal(List<Item> items) {\n\
                  render() {\n\
                  public async Task<int> GetCountAsync(int id) {\n";
    assert_eq!(
        names(text),
        [
            "computetotal",
            "getcountasync",
            "loaduser",
            "main",
            "render"
        ]
    );
}

#[test]
fn kotlin_swift_and_namespaces() {
    let text = "fun parseConfig(path: String): Config {\n\
                data class Point(val x: Int)\n\
                protocol Drawable {\n\
                namespace Billing {\n\
                object Registry {\n";
    assert_eq!(
        names(text),
        ["billing", "drawable", "parseconfig", "point", "registry"]
    );
}

#[test]
fn prose_words_only_count_where_code_puts_them() {
    // "type", "module" and "object" are ordinary words unless they lead a line.
    assert_eq!(
        names("Change the type of the module object here.\nSee the class docs."),
        ["docs"]
    );
}

#[test]
fn module_constants_and_package_variables() {
    let go = "var ErrShort = errors.New(\"short\")\n\
              const MaxLen int = 8\n\
              const (\n\tStateIdle State = iota\n\tStateBusy\n\t// comment\n)\n\
              var (\n\tcache map[string]int\n)\n\
              var _ io.Reader = (*Cart)(nil)\n";
    assert_eq!(
        names(go),
        ["cache", "errshort", "maxlen", "statebusy", "stateidle"]
    );
    assert_eq!(
        names("pub const MAX_BLOCKS: usize = 16;\npub(crate) static NAME: &str = \"x\";\n"),
        ["max_blocks", "name"]
    );
    assert_eq!(
        names("export const LIMIT = 8;\nconst fs = require(\"fs\");\nconst { a } = b;\n"),
        ["limit"]
    );
    assert_eq!(
        names("MAX_RETRIES = 3\nTIMEOUT: float = 2.5\nNOTE: see docs\nFOO\nX == Y\n"),
        ["max_retries", "timeout"]
    );
}

#[test]
fn locals_and_c_types_stay_mentions() {
    // Indented bindings are locals; C-style headers lead with a type word.
    assert_eq!(
        names(
            "    const limit = 8\n    MAX = 3\nstatic int count(void);\nconst char *label = \"x\";\n"
        ),
        Vec::<String>::new()
    );
}
