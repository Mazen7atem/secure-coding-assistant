# Presentation outline

Owner: Everyone (ALL-3). The slides are in [slides.pptx](slides.pptx). Each slide has speaker notes with a proposal
for what to say. Use your own words. The live demo has its own [guide](demo.md).

| Slide | Topic | Who | Time |
|---|---|---|---|
| 1 | Title | Mazen | 0:20 |
| 2 | The problem and our contribution | Mazen | 1:00 |
| 3 | Similar tools | Mazen | 0:50 |
| 4 | Architecture | Mazen | 1:00 |
| 5 | Taint tracking, with one trace | Mazen | 1:20 |
| 6 | A check that looks safe (optional) | Mazen | 0:50 |
| 7 | Safe uploads | Borhany | 1:00 |
| 8 | Compare two scans, and the report | Borhany | 1:00 |
| 9 | Evaluation | Borhany | 1:00 |
| 10 | Real code and false alarms (optional) | Borhany | 0:50 |
| 11 | Web page and live editor | Ziad | 2:00 |
| 12 | Live demo | Everyone | see the [demo guide](demo.md) |
| 13 | Conclusion and questions | Everyone | 0:40 |

This is about 12 minutes without the demo, or 10 without the optional slides. The time limit is not known yet (TBD),
so check it before you practise.

Every member can be asked about their own four vulnerability types.

## Changing the slides

The numbers on slides 9 and 10 come from [section 07](../report/07-testing-results.md). Change them when a detector
changes: run `python evaluation/evaluate.py` for slide 9.

Only one person should edit `slides.pptx` at a time, because git cannot merge two versions of it.

## Practice

Tick your name when you have practised your part aloud, with a clock.

- [ ] Mazen
- [ ] Borhany
- [ ] Ziad
