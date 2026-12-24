// ---- Needs approval? ----
// Runs after the alert message was sent. Only alerts whose action is possible and whose severity
// reaches APPROVAL_FROM go on to the response workflow; everything else ends here.
// Reaching this node proves that Telegram accepted the message, so the case now counts as seen for the full window.
const f = $('Build message').first().json;
const seen = $getWorkflowStaticData('global').seen ?? {};
const entry = seen[$('Validate and dedupe').first().json.dedupe_key];
if (entry) entry.delivered = true;
return f.action?.offer === true ? [{ json: f }] : [];
