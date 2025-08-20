const express = require("express");
const bodyParser = require("body-parser");
const cookieParser = require("cookie-parser");
const cors = require("cors");
const passport = require("passport");
const SamlStrategy = require("passport-saml").Strategy;
const jwt = require("jsonwebtoken");

// ----- Config (use process.env or inline values) -----
const PORT = process.env.PORT || 4000;
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || "http://localhost:3000";

const IDP_ENTRYPOINT = process.env.IDP_ENTRYPOINT || "http://openam.example.org:8080/openam/SSORedirect/metaAlias/idp";
const IDP_CERT = process.env.IDP_CERT || `-----BEGIN CERTIFICATE-----
MIIDaDCCAlCgAwIBAgIDcB/YMA0GCSqGSIb3DQEBCwUAMGUxCzAJBgNVBAYTAlVLMRAwDgYDVQQI EwdCcmlzdG9sMRAwDgYDVQQHEwdCcmlzdG9sMRIwEAYDVQQKEwlGb3JnZVJvY2sxDzANBgNVBAsT Bk9wZW5BTTENMAsGA1UEAxMEdGVzdDAeFw0xNjAzMTgxMTU2MjhaFw0yNjAzMTYxMTU2MjhaMGUx CzAJBgNVBAYTAlVLMRAwDgYDVQQIEwdCcmlzdG9sMRAwDgYDVQQHEwdCcmlzdG9sMRIwEAYDVQQK EwlGb3JnZVJvY2sxDzANBgNVBAsTBk9wZW5BTTENMAsGA1UEAxMEdGVzdDCCASIwDQYJKoZIhvcN AQEBBQADggEPADCCAQoCggEBAKNbl89eP6B8kZATNSPe3+OZ3esLx31hjX+dakHtPwXCAaCKqJFw jwKdxyRuPdsVG+8Dbk3PGhk26aJrSE93EpxeqmQqxNPMeD+N0/8pjkuVYWwPIQ/ts2iTiWOVn7wz lE4ASfvupqOR5pjuYMWNo/pd4L7QNjUCKoAt9H11HMyiP+6roo/EYgX4AH7OAhfUMncYsopWhkW/ ze9z8wTXc8BAEgDmt8zFCez1CtqJB/MlSBUGDgk8oHYDsHKmx05baBaOBQ8LRGP5SULSbRtu34eL FootBIn0FvUZSnwTiSpbaHHRgWrMOVm07oSLWBuO3h/bj38zBuuqqVsAK8YuyoECAwEAAaMhMB8w HQYDVR0OBBYEFHxfAbr6PQ5Xgc+jVx+AGTPnnpWZMA0GCSqGSIb3DQEBCwUAA4IBAQAZBMJ29/2i dv1ztC6ArHtB4kw/nHHwthXFwtWAN7sRPB8tLW7fD8aJ43RQr5107Bg1Lgkmt+FZxpafqUC/mukj IzGzbW0COMSOTcWUGss+HxK6M6Fl9aOzKJMct1uOSpPFgjItcGqydGZXR2FH93vXWoAotUwtZ119 IixIdxpOJwYJg0HFn+GEfpU1PmiLfq2/uwqJ0hGCNfNcm9puagzhQrcDFOnolxjnYPSfSkU5wxlG o99yE5eJwoHXXU7csaZVttmx7sPj1lUENogXUM6JMqzSyEIm1XCOCL8rZJkZ781W5CwZhuJTNzV3 1sBREs8FaaCeksu7Y48BmkUqw6E9
-----END CERTIFICATE-----`;

const SP_ENTITY_ID = process.env.SP_ENTITY_ID || "ssobackend";
const ACS_PATH = process.env.ACS_PATH || "/login/callback";

const JWT_SECRET = process.env.JWT_SECRET || "supersecret";
const JWT_EXPIRES = process.env.JWT_EXPIRES || "1h";

// ----- App & Middlewares -----
const app = express();

app.use(bodyParser.urlencoded({ extended: false }));
app.use(bodyParser.json());
app.use(cookieParser());

// Allow React app to call this API
app.use(
  cors({
    origin: FRONTEND_ORIGIN,
    credentials: true,
  })
);

app.use(passport.initialize());

// ----- SAML Strategy (SP) -----
passport.use(
  new SamlStrategy(
    {
      // Where the IdP expects to POST the SAML Response
      path: ACS_PATH, // e.g. /login/callback

      // IdP details
      entryPoint: IDP_ENTRYPOINT, // from OpenAM metadata
      issuer: SP_ENTITY_ID,       // SP entityID (must match your SP metadata)

      // Verify signatures from IdP
      cert: IDP_CERT,

      // If your IdP encrypts assertions, add:
      // decryptionPvk: fs.readFileSync("./sp-encryption.key", "utf8"),

      // Optional: sign AuthnRequests (recommended in prod)
      // privateCert: fs.readFileSync("./sp-signing.key", "utf8"),
      // signatureAlgorithm: "sha256",
    },
    (profile, done) => {
      // Map attributes from SAML profile
      const email =
        profile.email ||
        profile.mail ||
        profile["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"] ||
        profile.nameID;

      // Attach what you need in your JWT
      const user = {
        id: profile.nameID,
        email,
        attributes: profile, // keep if you need more attrs
      };
      return done(null, user);
    }
  )
);

// ----- Helpers -----
function signJwt(user) {
  return jwt.sign(
    { sub: user.id, email: user.email },
    JWT_SECRET,
    { expiresIn: JWT_EXPIRES }
  );
}


// ----- Routes -----
// 1) Kick off SAML login (redirects to OpenAM). No sessions:
app.get("/login", passport.authenticate("saml", { session: false }));

// 2) ACS endpoint (OpenAM posts SAML Response here)
app.post(
  "/login/callback",
  passport.authenticate("saml", { session: false }),
  (req, res) => {
    console.log("SAML User:", req.user);

    const token = jwt.sign(
      {
        id: req.user?.id || "no-id",
        email:
          req.user?.email ||
          req.user?.mail ||
          req.user?.NameID ||
          "no-email",
      },
      "supersecret",
      { expiresIn: "1h" }
    );

    console.log("Generated JWT:", token);

    // ✅ Send token back to React
    res.redirect(`http://localhost:3000/?token=${token}`);
  }
);


// 3) Who am I (protected)
app.get("/me", authMiddleware, (req, res) => {
  res.json({ user: req.user });
});
function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ error: "Missing token" });

  const token = authHeader.split(" ")[1];
  jwt.verify(token, "supersecret", (err, decoded) => {
    if (err) return res.status(401).json({ error: "Invalid token" });
    req.user = decoded;
    next();
  });
}

app.get("/profile", authMiddleware, (req, res) => {
  res.json({ user: req.user });
});

// 4) Backend logout (clears app cookie). NOTE: SAML SLO is separate.
//app.post("/logout", (req, res) => {
  //res.clearCookie("token", { httpOnly: true, sameSite: "lax", secure: false });
 // res.status(204).end();
//});
// Local logout (clears token client-side)
app.get("/logout", (req, res) => {
  // Clear JWT client-side by redirecting with a flag
  // Also hit OpenAM's SLO (Single Logout) endpoint
  const openamLogoutUrl = "http://openam.example.rg:8080/openam/IDPSloInit"; 
  // ^ replace with your OpenAM IdP SLO endpoint (from metadata)

  res.redirect(`${openamLogoutUrl}?return=${encodeURIComponent("http://localhost:3000/logout-success")}`);
});

// Health check
app.get("/", (_req, res) => res.send("SAML SP is up"));

app.listen(PORT, () =>
  console.log(`SP backend running at http://localhost:${PORT}`)
);
