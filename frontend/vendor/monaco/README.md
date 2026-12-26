# Monaco Editor 0.58.0

Copied without changes from the official npm package, so the editor works offline.

- Source: <https://registry.npmjs.org/monaco-editor/-/monaco-editor-0.58.0.tgz>
- Package checksum (npm integrity):
  `sha512-Lj5hlfT4zdM5GSG9VxTHslWnwibGBvO6d9Mq/+9zmb1CkTZnib4+uAZUKl1zg+tMHRgY2OGax6hHKZNBtldR1g==`
- Copied: `min/vs/` (as `vs/`), `LICENSE` (MIT) and `ThirdPartyNotices.txt`

Do not edit the files in `vs/`. To upgrade, replace them with another release and update this file.

To load the editor in a page:

```html
<div id="editor" style="height: 20rem"></div>
<script src="/vendor/monaco/vs/loader.js"></script>
<script>
  require.config({ paths: { vs: "/vendor/monaco/vs" } });
  require(["vs/editor/editor.main"], () => {
    monaco.editor.create(document.getElementById("editor"), { value: "", language: "python" });
  });
</script>
```
