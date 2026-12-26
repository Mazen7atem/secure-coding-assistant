function evaluateDiscount(req, res) {
  const expression = req.query.formula;
  const total = eval(expression); // VULNERABLE
  res.json({ total });
}
