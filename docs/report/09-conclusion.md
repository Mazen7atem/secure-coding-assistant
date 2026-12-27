# Conclusion

Owner: Everyone.

## What we achieved

We wanted to build a tool that does more than print warnings. The loop of detect, explain, fix and verify now works
through the API:

- **Detect.** Our own engine reads Python, JavaScript and C. It follows untrusted data through a function,
  understands common checks, and tells the user how certain it is.
- **Explain.** Each finding of a finished detector shows its severity, its place, its danger and a recommendation.
  If it depends on data flow, it also shows the path of the data.
- **Fix.** Each finding shows a vulnerable and a corrected example in the language of the scanned code.
- **Verify.** Two scans can be compared, and the result can be downloaded as a report.

Eight of the twelve planned detectors are finished: four for Python and four for JavaScript. Each one finds its
vulnerable sample at the right line and reports nothing for the corrected sample. We also scanned thousands of files
that we did not write, without a crash. These results show that the detectors work for typical cases. They do not
show that the tool finds every problem, and the [limitations](08-limitations.md) explain why.

The three detectors for C, the detector for hardcoded credentials, and the web page with the live editor are not
finished at the time of writing. Every scan names the missing detectors for its languages, so that a user does not take an
empty result for a safe program.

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

1. **Finish the planned parts:** the last four detectors and the web page.
2. **Follow data between functions**, first inside one file. This would remove our most important limitation.
3. **Measure with more code.** We have one vulnerable sample for each type, and we wrote it ourselves. A public
   collection of vulnerable programs would give a more honest number.
4. **Use the same method in JavaScript and Python.** The JavaScript detectors use a simpler method, which gives more
   false alarms.
5. **Let the user mark a false alarm**, so that the next scan does not show it again.
6. **Bring the tool into the editor.** The API can already scan a piece of code, so an extension for an editor would
   only have to send the code and show the answer.
