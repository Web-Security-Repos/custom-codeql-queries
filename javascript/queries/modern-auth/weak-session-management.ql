/**
 * @name Weak Session Management
 * @description Detects weak session management practices that could lead to session hijacking or fixation
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision medium
 * @id js/weak-session-management
 * @tags security
 *       external/cwe/cwe-384
 *       session
 *       authentication
 */

import javascript

/**
 * Session configuration
 */
class SessionConfig extends DataFlow::ObjectLiteralNode {
  SessionConfig() {
    exists(DataFlow::CallNode sessionCall |
      sessionCall = DataFlow::moduleImport("express-session").getACall() and
      this = sessionCall.getArgument(0)
    )
  }
  
  predicate hasSecureCookies() {
    exists(DataFlow::ObjectLiteralNode cookie |
      this.hasPropertyWrite("cookie", cookie) and
      cookie.hasPropertyWrite("secure", any(DataFlow::Node n | n.getBooleanValue() = true))
    )
  }
  
  predicate hasHttpOnlyCookies() {
    exists(DataFlow::ObjectLiteralNode cookie |
      this.hasPropertyWrite("cookie", cookie) and
      cookie.hasPropertyWrite("httpOnly", any(DataFlow::Node n | n.getBooleanValue() = true))
    )
  }
  
  predicate hasSameSite() {
    exists(DataFlow::ObjectLiteralNode cookie |
      this.hasPropertyWrite("cookie", cookie) and
      cookie.hasPropertyWrite("sameSite", _)
    )
  }
  
  predicate hasWeakSecret() {
    exists(DataFlow::Node secret |
      this.hasPropertyWrite("secret", secret) and
      (
        // Hardcoded secret
        secret.asExpr() instanceof ConstantString and
        secret.getStringValue().length() < 32
      )
    )
  }
  
  predicate regeneratesSession() {
    exists(DataFlow::MethodCallNode regen |
      regen.getMethodName() = "regenerate" and
      regen.getReceiver().asExpr().(PropAccess).getPropertyName() = "session"
    )
  }
}

/**
 * Session fixation vulnerability
 */
class SessionFixation extends DataFlow::FunctionNode {
  SessionFixation() {
    // Login function that doesn't regenerate session
    exists(DataFlow::CallNode call |
      call.getContainer() = this and
      (call.getCalleeName().toLowerCase().matches("%login%") or
       call.getCalleeName().toLowerCase().matches("%auth%")) and
      not exists(DataFlow::MethodCallNode regen |
        regen.getContainer() = this and
        regen.getMethodName() = "regenerate" and
        regen.getReceiver().asExpr().(PropAccess).getPropertyName() = "session"
      )
    )
  }
}

/**
 * Predictable session ID
 */
class PredictableSessionId extends DataFlow::PropWrite {
  PredictableSessionId() {
    this.getPropertyName() in ["sessionId", "session_id", "sid"] and
    exists(DataFlow::Node value |
      value = this.getRhs() and
      (
        // Using timestamp
        value.asExpr().(CallExpr).getCalleeName() = ["Date.now", "getTime"] or
        // Using Math.random (not cryptographically secure)
        value.asExpr().(CallExpr).getCalleeName() = "random" or
        // Sequential counter
        value.asExpr() instanceof AddExpr
      )
    )
  }
}

/**
 * Missing session timeout
 */
predicate hasSessionTimeout(SessionConfig config) {
  exists(DataFlow::ObjectLiteralNode cookie |
    config.hasPropertyWrite("cookie", cookie) and
    cookie.hasPropertyWrite("maxAge", _)
  ) or
  config.hasPropertyWrite("rolling", _)
}

from DataFlow::Node issue, string message
where
  (exists(SessionConfig config |
     not config.hasSecureCookies() and
     issue = config and
     message = "Session cookies not marked as secure (vulnerable to interception over HTTP)"
   ) or
   exists(SessionConfig config |
     not config.hasHttpOnlyCookies() and
     issue = config and
     message = "Session cookies not marked as httpOnly (vulnerable to XSS attacks)"
   ) or
   exists(SessionConfig config |
     not config.hasSameSite() and
     issue = config and
     message = "Session cookies missing sameSite attribute (vulnerable to CSRF)"
   ) or
   exists(SessionConfig config |
     config.hasWeakSecret() and
     issue = config and
     message = "Session using weak or hardcoded secret"
   ) or
   exists(SessionConfig config |
     not hasSessionTimeout(config) and
     issue = config and
     message = "Session missing timeout configuration"
   ) or
   issue instanceof SessionFixation and
   message = "Login function doesn't regenerate session (vulnerable to session fixation)" or
   issue instanceof PredictableSessionId and
   message = "Session ID generated using predictable method")
select issue, message
