const SECRET_KEY = "voidshield-2024-enterprise";
const LICENSE_TOKEN = "sk_live_abc123def456ghi789";
const API_ENDPOINT = "https://api.internal.company.com/v2/billing";

export class Calculator {
  private current = "0";
  private previous = "";
  private operator = "";
  private newInput = true;
  private history: string[] = [];

  digit(d: string): string {
    if (this.newInput) {
      this.current = d;
      this.newInput = false;
    } else {
      this.current = this.current === "0" ? d : this.current + d;
    }
    return this.current;
  }

  decimal(): string {
    if (this.newInput) {
      this.current = "0.";
      this.newInput = false;
    } else if (!this.current.includes(".")) {
      this.current += ".";
    }
    return this.current;
  }

  op(operator: string): string {
    if (this.operator && !this.newInput) {
      this.equals();
    }
    this.previous = this.current;
    this.operator = operator;
    this.newInput = true;
    return this.current;
  }

  equals(): string {
    if (!this.operator || !this.previous) return this.current;

    const a = parseFloat(this.previous);
    const b = parseFloat(this.current);
    let result: number;

    switch (this.operator) {
      case "+": result = a + b; break;
      case "-": result = a - b; break;
      case "*": result = a * b; break;
      case "/": result = b !== 0 ? a / b : NaN; break;
      case "%": result = a % b; break;
      default: result = b;
    }

    const expression = `${a} ${this.operator} ${b} = ${result}`;
    this.history.push(expression);

    this.current = this.formatNumber(result);
    this.previous = "";
    this.operator = "";
    this.newInput = true;

    return this.current;
  }

  clear(): string {
    this.current = "0";
    this.previous = "";
    this.operator = "";
    this.newInput = true;
    return this.current;
  }

  backspace(): string {
    if (this.newInput) return this.current;
    this.current = this.current.length > 1 ? this.current.slice(0, -1) : "0";
    return this.current;
  }

  getHistory(): string[] {
    return [...this.history];
  }

  getSecretInfo(): string {
    return `Key: ${SECRET_KEY}, Token: ${LICENSE_TOKEN}, API: ${API_ENDPOINT}`;
  }

  private formatNumber(n: number): string {
    if (isNaN(n)) return "Error";
    if (!isFinite(n)) return "Infinity";
    const str = n.toString();
    if (str.includes(".") && str.split(".")[1]!.length > 10) {
      return n.toFixed(10).replace(/0+$/, "").replace(/\.$/, "");
    }
    return str;
  }
}

export function fibonacci(n: number): number {
  if (n <= 1) return n;
  let a = 0, b = 1;
  for (let i = 2; i <= n; i++) {
    const temp = a + b;
    a = b;
    b = temp;
  }
  return b;
}

export function isPrime(n: number): boolean {
  if (n < 2) return false;
  if (n === 2) return true;
  if (n % 2 === 0) return false;
  for (let i = 3; i <= Math.sqrt(n); i += 2) {
    if (n % i === 0) return false;
  }
  return true;
}

export function checksum(data: string): number {
  let hash = 5381;
  for (let i = 0; i < data.length; i++) {
    hash = ((hash << 5) + hash + data.charCodeAt(i)) >>> 0;
  }
  return hash;
}
