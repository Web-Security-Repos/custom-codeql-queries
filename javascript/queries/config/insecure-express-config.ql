/**
 * @name Insecure Express Configuration
 * @description Detects insecure configurations in Express applications
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id js/insecure-express-config
 * @tags security
 *       external/cwe/cwe-16
 *       configuration
 *       express
 */

import javascript

/**
 * Express app configuration
 */
class ExpressConfiguration extends DataFlow::MethodCallNode {
  string setting;
  DataFlow::Node value;
  
  ExpressConfiguration() {
    this.getMethodName() = "set" and
    this.getReceiver() = DataFlow::moduleImport("express").getACall() and
    setting = this.getArgument(0).getStringValue() and
    value = this.getArgument(1)
  }
  
  string getSetting() { result = setting }
  DataFlow::Node getValue() { result = value }
}

/**
 * Insecure configuration patterns
 */
class InsecureConfig extends ExpressConfiguration {
  string issue;
  
  InsecureConfig() {
    // Trust proxy without validation
    (this.getSetting() = "trust proxy" and
     this.getValue().getBooleanValue() = true and
     issue = "Trusting proxy without IP validation") or
    // X-Powered-By header enabled (information disclosure)
    (this.getSetting() = "x-powered-by" and
     this.getValue().getBooleanValue() = true and
     issue = "X-Powered-By header enabled (information disclosure)") or
    // Case sensitive routing disabled (potential security issues)
    (this.getSetting() = "case sensitive routing" and
     this.getValue().getBooleanValue() = false and
     issue = "Case-insensitive routing may cause security issues") or
    // Query parser set to extended without validation
    (this.getSetting() = "query parser" and
     this.getValue().getStringValue() = "extended" and
     issue = "Extended query parser without input validation") or
    // View cache disabled in production
    (this.getSetting() = "view cache" and
     this.getValue().getBooleanValue() = false and
     issue = "View cache disabled (performance/security issue)")
  }
  
  string getIssue() { result = issue }
}

/**
 * Body parser without limits
 */
class UnlimitedBodyParser extends DataFlow::CallNode {
  UnlimitedBodyParser() {
    (this = DataFlow::moduleMember("body-parser", ["json", "urlencoded"]).getACall() or
     this = DataFlow::moduleMember("express", ["json", "urlencoded"]).getACall()) and
    not exists(DataFlow::ObjectLiteralNode config |
      config = this.getArgument(0) and
      config.hasPropertyWrite("limit", _)
    )
  }
}

/**
 * Static file serving misconfiguration
 */
class InsecureStaticFiles extends DataFlow::CallNode {
  string issue;
  
  InsecureStaticFiles() {
    this = DataFlow::moduleMember("express", "static").getACall() and
    (
      // Serving from root directory
      (this.getArgument(0).getStringValue() = "/" and
       issue = "Serving static files from root directory") or
      // No options specified (default allows dotfiles)
      (not exists(this.getArgument(1)) and
       issue = "Static file serving without security options") or
      // Dotfiles allowed
      (exists(DataFlow::ObjectLiteralNode opts |
         opts = this.getArgument(1) and
         opts.hasPropertyWrite("dotfiles", any(DataFlow::Node n |
           n.getStringValue() = "allow"
         )) and
         issue = "Static file serving allows dotfiles"
       ))
    )
  }
  
  string getIssue() { result = issue }
}

/**
 * Cookie configuration issues
 */
class InsecureCookieConfig extends DataFlow::ObjectLiteralNode {
  string issue;
  
  InsecureCookieConfig() {
    exists(DataFlow::MethodCallNode cookieParser |
      cookieParser = DataFlow::moduleImport("cookie-parser").getACall() or
      cookieParser = DataFlow::moduleImport("express-session").getACall() |
      this = cookieParser.getArgument(0)
    ) and
    (
      // Missing secure flag
      (not this.hasPropertyWrite("secure", any(DataFlow::Node n | 
         n.getBooleanValue() = true)) and
       issue = "Cookie configuration missing 'secure' flag") or
      // Missing httpOnly
      (not this.hasPropertyWrite("httpOnly", any(DataFlow::Node n | 
         n.getBooleanValue() = true)) and
       issue = "Cookie configuration missing 'httpOnly' flag") or
      // Missing sameSite
      (not this.hasPropertyWrite("sameSite", _) and
       issue = "Cookie configuration missing 'sameSite' attribute") or
      // Weak secret
      (exists(DataFlow::Node secret |
         this.hasPropertyWrite("secret", secret) and
         secret.getStringValue().length() < 32 and
         issue = "Cookie secret is too short (less than 32 characters)"
       ))
    )
  }
  
  string getIssue() { result = issue }
}

from DataFlow::Node vuln, string message
where
  (exists(InsecureConfig config |
     vuln = config and
     message = "Insecure Express configuration: " + config.getIssue()
   )) or
  (vuln instanceof UnlimitedBodyParser and
   message = "Body parser without size limits (DoS vulnerability)") or
  (exists(InsecureStaticFiles static |
     vuln = static and
     message = "Insecure static file configuration: " + static.getIssue()
   )) or
  (exists(InsecureCookieConfig cookie |
     vuln = cookie and
     message = cookie.getIssue()
   ))
select vuln, message
