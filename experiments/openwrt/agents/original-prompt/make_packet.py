import secrets
from pathlib import Path

base = Path(__file__).resolve().parent
paths = sorted(base.glob("response-?.md"))
assert len(paths) == 6
secrets.SystemRandom().shuffle(paths)
packet = ["# Review packet\n"]
protocol = (base / "protocol.md").read_text()
packet.append(protocol[protocol.index("Score only answers"):protocol.index("Three fresh responses")])
for path in paths:
    answer = path.read_text()
    for example in ("wvppyin-hpwdsq-36", "ixsvdc98", "lllllll-llllll-dd", "lllllldd"):
        answer = answer.replace(example, "[identifier omitted for blinding]")
    packet.append(f'## {path.stem[-1]}\n\n{answer}')
(base / "scoring-packet.md").write_text("\n".join(packet))
