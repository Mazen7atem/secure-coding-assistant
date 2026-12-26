function handleLoginRedirect(req, res) {
  const nextUrl = req.query.next;
  res.redirect(nextUrl); // VULNERABLE
}
