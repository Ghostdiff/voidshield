import { Calculator, fibonacci, isPrime, checksum } from "./calculator";

const calc = new Calculator();
const display = document.getElementById("display")!;
const log = document.getElementById("log")!;
const status = document.getElementById("status")!;

function updateDisplay(value: string) {
  display.textContent = value;
}

function addLog(text: string) {
  const div = document.createElement("div");
  div.textContent = text;
  log.prepend(div);
  if (log.children.length > 10) log.removeChild(log.lastChild!);
}

// Wire up calculator to global scope for onclick handlers
(window as any).calc = {
  digit: (d: string) => updateDisplay(calc.digit(d)),
  decimal: () => updateDisplay(calc.decimal()),
  op: (o: string) => {
    const result = calc.op(o);
    updateDisplay(result);
  },
  equals: () => {
    const result = calc.equals();
    updateDisplay(result);
    const history = calc.getHistory();
    if (history.length > 0) {
      addLog(history[history.length - 1]!);
    }
  },
  clear: () => updateDisplay(calc.clear()),
  backspace: () => updateDisplay(calc.backspace()),
};

// Run verification tests
function verify() {
  const tests: { name: string; pass: boolean }[] = [];

  // Calculator tests
  const c = new Calculator();
  c.digit("3"); c.op("+"); c.digit("4");
  tests.push({ name: "3 + 4 = 7", pass: c.equals() === "7" });

  c.clear(); c.digit("1"); c.digit("0"); c.op("*"); c.digit("5");
  tests.push({ name: "10 * 5 = 50", pass: c.equals() === "50" });

  c.clear(); c.digit("1"); c.digit("0"); c.digit("0"); c.op("/"); c.digit("3");
  tests.push({ name: "100 / 3 = 33.3...", pass: c.equals().startsWith("33.3") });

  c.clear(); c.digit("7"); c.op("-"); c.digit("3");
  tests.push({ name: "7 - 3 = 4", pass: c.equals() === "4" });

  c.clear(); c.digit("1"); c.digit("0"); c.op("%"); c.digit("3");
  tests.push({ name: "10 % 3 = 1", pass: c.equals() === "1" });

  // Fibonacci
  tests.push({ name: "fib(10) = 55", pass: fibonacci(10) === 55 });
  tests.push({ name: "fib(20) = 6765", pass: fibonacci(20) === 6765 });
  tests.push({ name: "fib(0) = 0", pass: fibonacci(0) === 0 });

  // Prime
  tests.push({ name: "isPrime(7) = true", pass: isPrime(7) === true });
  tests.push({ name: "isPrime(10) = false", pass: isPrime(10) === false });
  tests.push({ name: "isPrime(97) = true", pass: isPrime(97) === true });

  // Checksum
  const hash1 = checksum("hello");
  const hash2 = checksum("hello");
  const hash3 = checksum("world");
  tests.push({ name: "checksum deterministic", pass: hash1 === hash2 });
  tests.push({ name: "checksum differs", pass: hash1 !== hash3 });

  const passed = tests.filter(t => t.pass).length;
  const total = tests.length;
  const allPassed = passed === total;

  status.textContent = allPassed
    ? `✓ All ${total} tests passed — app works correctly${document.title.includes("Protected") ? " after Voidshield protection" : ""}`
    : `✗ ${total - passed}/${total} tests failed`;
  status.style.background = allPassed ? "#1a2e1a" : "#2e1a1a";
  status.style.color = allPassed ? "#00ff88" : "#ff4444";

  tests.forEach(t => addLog(`${t.pass ? "✓" : "✗"} ${t.name}`));
}

verify();
