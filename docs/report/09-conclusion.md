# Conclusion

Owner: Everyone.

## What we achieved

We wanted to build a tool that does more than print warnings. The loop of detect, explain, fix and verify now works in
the web page:

- **Detect.** Our own engine reads Python, JavaScript and C. It follows untrusted data through a function,
  understands common checks, and tells the user how certain it is.
- **Explain.** Each finding shows its severity, its place, its danger and a recommendation.
  If it depends on data flow, it also shows the path of the data.
- **Fix.** Each finding shows a vulnerable and a corrected example in the language of the scanned code.
- **Verify.** Two scans can be compared, and the result can be downloaded as a report.

All twelve planned detectors are finished: four for Python, four for JavaScript, three for C, and one for
all three languages. Each one finds its vulnerable sample at the right line and reports nothing for the corrected
sample. The live editor checks the code while the developer types, and everything works without internet.

We also scanned thousands of files that we did not write, without a crash. These results show that the detectors work
for typical cases. They do not show that the tool finds every problem. The scan of real code also helped us to improve
the tool: the detector for hardcoded credentials first gave more than 1,000 false alarms in one editor, and now it
gives none there. The [limitations](08-limitations.md) describe the gaps that we know.

## What we learned

- **Finding the dangerous function is the easy part.** It is much harder to decide if the data is dangerous. Most of
  the taint tracker therefore deals with checks, branches and cleaned data.
- **A check that looks correct can be wrong.** `path.startswith("/srv/files/")` accepts `/srv/files/../../etc/passwd`.
  The tool must know the difference, or it calls a dangerous program safe.
- **A security tool must be secure itself.** An uploaded archive can try to write outside its folder, and code in a
  report can contain a script.
- **Silence is dangerous.** A tool that skips a file without a message gives a false feeling of safety.
- **Shared data models made it possible to work in parallel.**
  A part could be written before the others existed.

## Future work

1. **Know more about C.** The tool should know the size of an array, and follow a number from `scanf` or through a
   calculation.
2. **Follow data between functions**, first inside one file. This would remove our most important limitation.
3. **Measure with more code.** We have one vulnerable sample for each type and language, and we wrote them ourselves. A public
   collection of vulnerable programs would give a more honest number.
4. **Use the taint tracker in all languages.** The JavaScript and C detectors use simpler methods, which give more
   false alarms and miss more.
5. **Let the user mark a false alarm**, so that the next scan does not show it again.
6. **Bring the tool into other editors.** The API can already scan a piece of code, so an extension for an editor would
   only have to send the code and show the answer.
