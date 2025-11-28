/**
 * @name Flask Security Misconfiguration
 * @description Detects insecure Flask configurations and missing security settings
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id py/flask-misconfiguration
 * @tags security
 *       external/cwe/cwe-16
 *       flask
 *       configuration
 */

import python
import semmle.python.frameworks.Flask

/**
 * Flask app configuration
 */
class FlaskConfig extends AttributeAssignment {
  Name app;
  string configName;
  AstNode value;
  
  FlaskConfig() {
    exists(AttributeAccess access |
      access = this.getTarget() and
      app = access.getObject() and
      app.getId() = "app" and
      access.getName() = "config" and
      configName = this.getValue().(SubscriptNode).getIndex().(StringLiteral).getValue() and
      value = this.getValue()
    )
  }
  
  string getConfigName() { result = configName }
  AstNode getConfigValue() { result = value }
}

/**
 * Insecure Flask configurations
 */
class InsecureFlaskConfig extends FlaskConfig {
  string issue;
  
  InsecureFlaskConfig() {
    // Debug mode enabled
    (this.getConfigName() = "DEBUG" and
     this.getConfigValue().(BooleanLiteral).booleanValue() = true and
     issue = "Debug mode enabled") or
    // Weak secret key
    (this.getConfigName() = "SECRET_KEY" and
     this.getConfigValue().(StringLiteral).getValue().length() < 32 and
     issue = "SECRET_KEY is too short") or
    // Session cookie not secure
    (this.getConfigName() = "SESSION_COOKIE_SECURE" and
     this.getConfigValue().(BooleanLiteral).booleanValue() = false and
     issue = "Session cookies not marked as secure") or
    // Session cookie not httponly
    (this.getConfigName() = "SESSION_COOKIE_HTTPONLY" and
     this.getConfigValue().(BooleanLiteral).booleanValue() = false and
     issue = "Session cookies not marked as httpOnly") or
    // Missing SameSite
    (this.getConfigName() = "SESSION_COOKIE_SAMESITE" and
     this.getConfigValue() = any(None n) and
     issue = "Session cookies missing SameSite attribute") or
    // Permanent session lifetime too long
    (this.getConfigName() = "PERMANENT_SESSION_LIFETIME" and
     exists(NumberLiteral n |
       n = this.getConfigValue() and
       n.getValue().toInt() > 86400
     ) and
     issue = "Session lifetime too long") or
    // JSON sort keys disabled (potential security issue)
    (this.getConfigName() = "JSON_SORT_KEYS" and
     this.getConfigValue().(BooleanLiteral).booleanValue() = false and
     issue = "JSON keys not sorted (potential security issue)")
  }
  
  string getIssue() { result = issue }
}

/**
 * Missing Flask-Talisman (security headers)
 */
class MissingFlaskTalisman extends Module {
  MissingFlaskTalisman() {
    // Flask app exists
    exists(Name app | app.getId() = "app") and
    // No Talisman import
    not exists(ImportMember imp |
      imp.getModule() = "flask_talisman" and
      imp.getName() = "Talisman"
    )
  }
}

/**
 * Insecure Flask-CORS configuration
 */
class InsecureFlaskCORS extends CallNode {
  string issue;
  
  InsecureFlaskCORS() {
    this.getFunc().(Name).getId() = "CORS" and
    exists(Keyword kwarg |
      kwarg = this.getAKeyword() and
      (
        // Wildcard origins
        (kwarg.getKey() = "origins" and
         kwarg.getValue().(StringLiteral).getValue() = "*" and
         issue = "CORS allows all origins (*)") or
        // Credentials with wildcard
        (kwarg.getKey() = "supports_credentials" and
         kwarg.getValue().(BooleanLiteral).booleanValue() = true and
         exists(Keyword origins |
           origins = this.getAKeyword() and
           origins.getKey() = "origins" and
           origins.getValue().(StringLiteral).getValue() = "*"
         ) and
         issue = "CORS allows credentials with wildcard origin")
      )
    )
  }
  
  string getIssue() { result = issue }
}

/**
 * Missing CSRF protection
 */
class MissingCSRFProtection extends Module {
  MissingCSRFProtection() {
    // Flask app with forms but no CSRF
    exists(ImportMember imp |
      imp.getModule() = "flask" and
      imp.getName() = "Flask"
    ) and
    not exists(ImportMember csrf |
      csrf.getModule() in ["flask_wtf", "flask_wtf.csrf"] and
      csrf.getName() in ["FlaskForm", "CSRFProtect"]
    )
  }
}

from AstNode vuln, string message
where
  (exists(InsecureFlaskConfig config |
     vuln = config and
     message = "Flask misconfiguration: " + config.getIssue()
   )) or
  (vuln instanceof MissingFlaskTalisman and
   message = "Flask application missing Talisman for security headers") or
  (exists(InsecureFlaskCORS cors |
     vuln = cors and
     message = "Flask-CORS misconfiguration: " + cors.getIssue()
   )) or
  (vuln instanceof MissingCSRFProtection and
   message = "Flask application appears to lack CSRF protection")
select vuln, message
