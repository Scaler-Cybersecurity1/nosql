function parseJson(value) {
  try {
    return { ok: true, data: JSON.parse(value || "{}") };
  } catch (err) {
    return { ok: false, error: "Invalid JSON input. Please provide valid JSON." };
  }
}

function timestamp() {
  return new Date().toISOString();
}

function pretty(obj) {
  return JSON.stringify(obj, null, 2);
}

function hasOperatorInjection(value) {
  return typeof value === "object" && value !== null;
}

function updateFlag(flagNode, { moduleId, exploited }) {
  const status = exploited ? "PAYLOAD_ACCEPTED" : "REQUEST_PROCESSED";
  const moduleTag = moduleId === "authBypass" ? "AUTH" : "CATALOG";
  flagNode.textContent = `FLAG{SCALER_${moduleTag}_RED_${status}}`;
  flagNode.className = exploited ? "lab-flag alert" : "lab-flag success";
}

function makeTimeline({
  mode,
  service,
  endpoint,
  requestBody,
  backendQuery,
  backendStep,
  outcome,
  impact
}) {
  return [
    `[${timestamp()}] ${service} (${mode.toUpperCase()} MODE)`,
    `Endpoint: ${endpoint}`,
    "",
    "Intercepted Request Body",
    pretty(requestBody),
    "",
    "Built Database Query",
    backendQuery,
    "",
    "Backend Processing",
    backendStep,
    "",
    "Result",
    outcome,
    "",
    "Security Impact",
    impact
  ].join("\n");
}

const handlers = {
  authBypass: {
    vulnerable(body) {
      const injected = hasOperatorInjection(body.username) || hasOperatorInjection(body.password);
      return {
        bad: injected,
        text: injected
          ? makeTimeline({
              mode: "vulnerable",
              service: "Identity API",
              endpoint: "POST /api/auth/login",
              requestBody: body,
              backendQuery: `db.users.findOne(${pretty({
                username: body.username,
                password: body.password
              })})`,
              backendStep: "Query builder directly used user JSON; MongoDB operators are interpreted as executable query conditions.",
              outcome: "200 OK - first matching account returned and session token issued.",
              impact: "Authentication bypass succeeds (for example with $ne payload) without valid credentials."
            })
          : makeTimeline({
              mode: "vulnerable",
              service: "Identity API",
              endpoint: "POST /api/auth/login",
              requestBody: body,
              backendQuery: `db.users.findOne(${pretty({
                username: body.username,
                password: body.password
              })})`,
              backendStep: "No operator object found in this request, so query behaves as expected.",
              outcome: "401 Unauthorized or valid login if credentials are correct.",
              impact: "No exploit triggered in this specific request."
            })
      };
    }
  },
  catalogSearch: {
    vulnerable(body) {
      const nameInjected = hasOperatorInjection(body.name);
      const whereInjected =
        typeof body.name === "object" && body.name !== null && Object.prototype.hasOwnProperty.call(body.name, "$where");
      const risky = nameInjected || whereInjected;

      return {
        bad: risky,
        text: risky
          ? makeTimeline({
              mode: "vulnerable",
              service: "Catalog API",
              endpoint: "POST /api/catalog/search",
              requestBody: body,
              backendQuery: `db.products.find(${pretty({
                tenantId: "partner-a",
                name: body.name
              })})`,
              backendStep: "Search filter merged raw client object into query. Operators like $ne and $where alter predicate logic.",
              outcome: "200 OK - broad or unintended result set returned.",
              impact: "Product records outside the intended scope can be exposed."
            })
          : makeTimeline({
              mode: "vulnerable",
              service: "Catalog API",
              endpoint: "POST /api/catalog/search",
              requestBody: body,
              backendQuery: `db.products.find(${pretty({
                tenantId: "partner-a",
                name: body.name
              })})`,
              backendStep: "No injected operator object in this request.",
              outcome: "200 OK - expected filtered product list.",
              impact: "No exploit triggered in this specific request."
            })
      };
    }
  }
};

const activity = document.getElementById("activity");

document.querySelectorAll(".module").forEach((card) => {
  const id = card.dataset.id;
  const input = card.querySelector(".payload");
  const flagNode = card.querySelector(".lab-flag");
  const runButton = card.querySelector(".action.run");
  const handler = handlers[id];

  runButton.addEventListener("click", () => {
    const parsed = parseJson(input.value);
    if (!parsed.ok) {
      activity.textContent = parsed.error;
      activity.className = "output bad";
      return;
    }

    const result = handler.vulnerable(parsed.data);
    activity.textContent = result.text;
    activity.className = result.bad ? "output bad" : "output warning";
    updateFlag(flagNode, { moduleId: id, exploited: result.bad });
  });
});
