"use strict";

const scale = Number(process.argv[2] || "1");

// 1. Hot JS loop triggering Sparkplug -> Maglev -> TurboFan JIT tiers.
function collatzSum(limit) {
  let total = 0;
  for (let start = 2; start <= limit; start++) {
    let x = start;
    let steps = 0;
    while (x !== 1) {
      if ((x & 1) === 0) {
        x = x / 2;
      } else {
        x = 3 * x + 1;
      }
      steps++;
    }
    total += steps;
  }
  return total;
}

// 2. Object allocation, GC pressure, Map/Array/JSON work.
function jsonWork(count) {
  const arr = [];
  for (let i = 0; i < count; i++) {
    arr.push({ id: i, tag: "item-" + (i % 23), score: (i * 37) % 1009 });
  }
  const s = JSON.stringify(arr);
  const back = JSON.parse(s);
  let sum = 0;
  for (let i = 0; i < back.length; i++) {
    sum += back[i].score;
  }
  return sum;
}

// 3. Minimal WebAssembly module (Liftoff + TurboFan Wasm JIT): sum 1..n.
const wasmBytes = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x07, 0x01, 0x03, 0x73, 0x75, 0x6d, 0x00, 0x00,
  0x0a, 0x1b, 0x01, 0x19, 0x01, 0x01, 0x7f,
  0x03, 0x40,
  0x20, 0x01, 0x20, 0x00, 0x6a, 0x21, 0x01,
  0x20, 0x00, 0x41, 0x01, 0x6b, 0x22, 0x00, 0x0d, 0x00,
  0x0b,
  0x20, 0x01, 0x0b,
]);
const wasmMod = new WebAssembly.Module(wasmBytes);
const wasmInst = new WebAssembly.Instance(wasmMod);

let c = 0;
let j = 0;
let w = 0;
for (let s = 0; s < scale; s++) {
  c += collatzSum(80000);
  j += jsonWork(15000);
  for (let r = 0; r < 200; r++) {
    w = (w + wasmInst.exports.sum(50000)) | 0;
  }
}
console.log(`node_ok collatz=${c} json=${j} wasm=${w}`);
