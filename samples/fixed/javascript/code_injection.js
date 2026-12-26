const DISCOUNT_RATES = {
  standard: 0.9,
  student: 0.8,
};

function evaluateDiscount(req, res) {
  const plan = req.query.plan;
  const rate = DISCOUNT_RATES[plan] ?? 1.0;
  const total = Number(req.query.price) * rate;
  res.json({ total });
}
