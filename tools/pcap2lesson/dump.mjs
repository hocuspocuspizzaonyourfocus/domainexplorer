// Lists every decoded message in a capture, for choosing frames in a lesson map.
//   node tools/pcap2lesson/dump.mjs captures/signin/ws01.pcapng [--fields <frame>]
import { analyze } from './analyze.mjs';

const [file, flag, arg] = process.argv.slice(2);
const { frames, messages } = analyze(file);
console.log(`${file}: ${frames.length} frames (${frames.filter((f) => f.duplicateOf).length} duplicates), ${messages.length} messages`);
for (const m of messages) {
  if (m.error) { console.log(`  #${m.frame}  ERROR ${m.error}`); continue; }
  const via = m.reassembledFrom ? ` (frames ${m.reassembledFrom.join(',')})` : '';
  console.log(`  #${String(m.frame).padEnd(5)} ${m.time.toFixed(3).padStart(8)}  ${m.src.padEnd(14)} -> ${m.dst.padEnd(14)} ${m.transport} ${m.proto.padEnd(5)} ${String(m.len).padStart(5)}  ${m.info}${via}`);
}
if (flag === '--fields') {
  const m = messages.find((x) => x.frame === Number(arg));
  for (const f of m.fields) console.log(`${'  '.repeat(f.depth)}${f.label} = ${f.value}  [${f.offset}+${f.length}]${f.opaque ? ' ··' : ''}${f.example ? ' E.G.' : ''}${f.lockedWith ? ` 🔒${f.lockedWith}` : ''}  (${f.path})`);
}
