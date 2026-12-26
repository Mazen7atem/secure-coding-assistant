const ALLOWED_DESTINATIONS = {
  dashboard: "/dashboard",
  profile: "/profile",
};

function handleLoginRedirect(req, res) {
  const destination = ALLOWED_DESTINATIONS[req.query.next] || "/dashboard";
  res.redirect(destination);
}
