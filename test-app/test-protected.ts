// End-to-end test: import the ORIGINAL source, protect it with Voidshield,
// then execute both original and protected — results must match.

import { transformSource } from "@voidshield/core";

const originalSource = `
var __result = (function() {
var SECRET_KEY = "voidshield-2024-enterprise";
var LICENSE_TOKEN = "sk_live_abc123def456ghi789";

function fibonacci(n) {
  if (n <= 1) return n;
  let a = 0, b = 1;
  for (let i = 2; i <= n; i++) {
    const temp = a + b;
    a = b;
    b = temp;
  }
  return b;
}

function isPrime(n) {
  if (n < 2) return false;
  if (n === 2) return true;
  if (n % 2 === 0) return false;
  for (let i = 3; i <= Math.sqrt(n); i += 2) {
    if (n % i === 0) return false;
  }
  return true;
}

function checksum(data) {
  let hash = 5381;
  for (let i = 0; i < data.length; i++) {
    hash = ((hash << 5) + hash + data.charCodeAt(i)) >>> 0;
  }
  return hash;
}

function calculator(a, op, b) {
  switch (op) {
    case "+": return a + b;
    case "-": return a - b;
    case "*": return a * b;
    case "/": return b !== 0 ? a / b : NaN;
    case "%": return a % b;
    default: return NaN;
  }
}

// Return test results
return {
  fib10: fibonacci(10),
  fib20: fibonacci(20),
  fib0: fibonacci(0),
  prime7: isPrime(7),
  prime10: isPrime(10),
  prime97: isPrime(97),
  prime2: isPrime(2),
  hash_hello: checksum("hello"),
  hash_world: checksum("world"),
  hash_deterministic: checksum("test") === checksum("test"),
  calc_add: calculator(3, "+", 4),
  calc_sub: calculator(10, "-", 3),
  calc_mul: calculator(6, "*", 7),
  calc_div: calculator(100, "/", 4),
  calc_mod: calculator(10, "%", 3),
  calc_div_zero: isNaN(calculator(1, "/", 0)),
  secret: SECRET_KEY,
  token: LICENSE_TOKEN,
};
})();
`;

async function runTest() {
  console.log("=== VOIDSHIELD END-TO-END TEST ===\n");

  // 1. Run original
  console.log("1. Running ORIGINAL code...");
  const originalResult = new Function(originalSource + "\nreturn __result;")();
  console.log("   Original results:", JSON.stringify(originalResult, null, 2));

  // 2. Transform with Voidshield
  console.log("\n2. Protecting with Voidshield...");
  const protected1 = await transformSource(originalSource, {
    seed: new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]),
    filename: "calculator.js",
  });

  console.log(`   Original size: ${originalSource.length} chars`);
  console.log(`   Protected size: ${protected1.code.length} chars`);
  console.log(`   Hash: ${protected1.hash}`);

  // Show a snippet of transformed code
  const lines = protected1.code.split("\n").filter(l => l.trim());
  console.log(`\n   First 10 lines of protected code:`);
  lines.slice(0, 10).forEach((l, i) => console.log(`   ${i + 1}: ${l}`));

  // 3. Run protected code
  console.log("\n3. Running PROTECTED code...");
  const protectedResult = new Function(protected1.code + "\nreturn __result;")();
  console.log("   Protected results:", JSON.stringify(protectedResult, null, 2));

  // 4. Compare
  console.log("\n4. COMPARING results...\n");
  const tests = [
    ["fib(10)", originalResult.fib10, protectedResult.fib10],
    ["fib(20)", originalResult.fib20, protectedResult.fib20],
    ["fib(0)", originalResult.fib0, protectedResult.fib0],
    ["isPrime(7)", originalResult.prime7, protectedResult.prime7],
    ["isPrime(10)", originalResult.prime10, protectedResult.prime10],
    ["isPrime(97)", originalResult.prime97, protectedResult.prime97],
    ["isPrime(2)", originalResult.prime2, protectedResult.prime2],
    ["checksum('hello')", originalResult.hash_hello, protectedResult.hash_hello],
    ["checksum('world')", originalResult.hash_world, protectedResult.hash_world],
    ["checksum deterministic", originalResult.hash_deterministic, protectedResult.hash_deterministic],
    ["3 + 4", originalResult.calc_add, protectedResult.calc_add],
    ["10 - 3", originalResult.calc_sub, protectedResult.calc_sub],
    ["6 * 7", originalResult.calc_mul, protectedResult.calc_mul],
    ["100 / 4", originalResult.calc_div, protectedResult.calc_div],
    ["10 % 3", originalResult.calc_mod, protectedResult.calc_mod],
    ["1 / 0 = NaN", originalResult.calc_div_zero, protectedResult.calc_div_zero],
    ["SECRET_KEY preserved", originalResult.secret, protectedResult.secret],
    ["LICENSE_TOKEN preserved", originalResult.token, protectedResult.token],
  ];

  let passed = 0;
  let failed = 0;
  for (const [name, expected, actual] of tests) {
    const match = expected === actual;
    console.log(`   ${match ? "PASS" : "FAIL"} ${name}: ${expected} ${match ? "==" : "!="} ${actual}`);
    if (match) passed++;
    else failed++;
  }

  // 5. Verify code is actually different
  console.log("\n5. Verify code was actually transformed...");
  const codesDiffer = originalSource !== protected1.code;
  console.log(`   Code is different from original: ${codesDiffer}`);

  // Check for XOR operators (constant blinding)
  const hasXor = protected1.code.includes("^");
  console.log(`   Has XOR operators (constant blinding): ${hasXor}`);

  // Check for dead code variables
  const hasDeadCode = /_v\d+/.test(protected1.code);
  console.log(`   Has dead code variables: ${hasDeadCode}`);

  // 6. Second variant with different seed
  console.log("\n6. Generate second variant (different seed)...");
  const protected2 = await transformSource(originalSource, {
    seed: new Uint8Array([99, 88, 77, 66, 55, 44, 33, 22, 11, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22]),
    filename: "calculator.js",
  });
  const variantsAreDifferent = protected1.code !== protected2.code;
  console.log(`   Variants differ from each other: ${variantsAreDifferent}`);

  // Run second variant too
  const result2 = new Function(protected2.code + "\nreturn __result;")();
  const secondVariantCorrect = result2.fib10 === 55 && result2.calc_add === 7 && result2.prime97 === true;
  console.log(`   Second variant also runs correctly: ${secondVariantCorrect}`);

  // Summary
  console.log("\n========================================");
  console.log(`RESULT: ${passed}/${passed + failed} tests passed`);
  console.log(`Code transformed: ${codesDiffer}`);
  console.log(`Multiple variants work: ${variantsAreDifferent && secondVariantCorrect}`);
  if (failed === 0 && codesDiffer && variantsAreDifferent) {
    console.log("STATUS: ALL TESTS PASSED — Protected code runs identically to original");
  } else {
    console.log("STATUS: SOME TESTS FAILED");
    process.exit(1);
  }
}

runTest().catch(e => { console.error(e); process.exit(1); });
