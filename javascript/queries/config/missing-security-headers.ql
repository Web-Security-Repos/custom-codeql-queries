/**
 * @name Missing Security Headers in Express Application
 * @description Detects Express applications missing critical security headers
 * @kind problem
 * @problem.severity warning
 * @security-severity 6.5
 * @precision high
 * @id js/missing-security-headers
 * @tags security
 *       external/cwe/cwe-693
 *       configuration
 *       headers
 */

import javascript

/**
 * Express app initialization
 */
class ExpressApp extends DataFlow::SourceNode {
  ExpressApp() {
    this = DataFlow::moduleImport("express").getACall()
  }
}

/**
 * Security header middleware
 */
class SecurityHeaderMiddleware extends DataFlow::CallNode {
  string headerType;
  
  SecurityHeaderMiddleware() {
    // Helmet middleware (comprehensive security headers)
    (this = DataFlow::moduleImport("helmet").getACall() and
     headerType = "helmet-all") or
    // Individual helmet components
    (this = DataFlow::moduleMember("helmet", "contentSecurityPolicy").getACall() and
     headerType = "csp") or
    (this = DataFlow::moduleMember("helmet", "hsts").getACall() and
     headerType = "hsts") or
    (this = DataFlow::moduleMember("helmet", "noSniff").getACall() and
     headerType = "x-content-type-options") or
    (this = DataFlow::moduleMember("helmet", "frameguard").getACall() and
     headerType = "x-frame-options") or
    (this = DataFlow::moduleMember("helmet", "xssFilter").getACall() and
     headerType = "x-xss-protection") or
    // Manual header setting
    (exists(DataFlow::MethodCallNode setHeader |
       setHeader.getMethodName() = "set" and
       setHeader.getArgument(0).getStringValue() in [
         "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options",
         "Strict-Transport-Security", "X-XSS-Protection", "X-Permitted-Cross-Domain-Policies"
       ] and
       this = setHeader and
       headerType = setHeader.getArgument(0).getStringValue()
     ))
  }
  
  string getHeaderType() { result = headerType }
}

/**
 * Check if app uses specific security header
 */
predicate hasSecurityHeader(ExpressApp app, string headerType) {
  exists(SecurityHeaderMiddleware middleware |
    middleware.getHeaderType() = headerType and
    app.getAMethodCall("use").getArgument(0) = middleware
  )
}

/**
 * Critical security headers that should be present
 */
class CriticalSecurityHeader extends string {
  CriticalSecurityHeader() {
    this in ["helmet-all", "csp", "hsts", "x-frame-options", 
             "x-content-type-options", "x-xss-protection"]
  }
  
  string getDescription() {
    this = "helmet-all" and result = "Helmet middleware (comprehensive security headers)"
    or
    this = "csp" and result = "Content Security Policy"
    or
    this = "hsts" and result = "Strict Transport Security (HSTS)"
    or
    this = "x-frame-options" and result = "X-Frame-Options (clickjacking protection)"
    or
    this = "x-content-type-options" and result = "X-Content-Type-Options (MIME sniffing protection)"
    or
    this = "x-xss-protection" and result = "X-XSS-Protection header"
  }
}

/**
 * CORS misconfiguration
 */
class InsecureCORS extends DataFlow::CallNode {
  string issue;
  
  InsecureCORS() {
    exists(DataFlow::ObjectLiteralNode config |
      this = DataFlow::moduleImport("cors").getACall() and
      config = this.getArgument(0) and
      (
        // Wildcard origin
        (config.hasPropertyWrite("origin", any(DataFlow::Node n | 
           n.getStringValue() = "*")) and
         issue = "CORS allows all origins (*)") or
        // Credentials with wildcard
        (config.hasPropertyWrite("credentials", any(DataFlow::Node n | 
           n.getBooleanValue() = true)) and
         config.hasPropertyWrite("origin", any(DataFlow::Node n | 
           n.getStringValue() = "*")) and
         issue = "CORS allows credentials with wildcard origin")
      )
    )
  }
  
  string getIssue() { result = issue }
}

from DataFlow::Node vuln, string message
where
  // Missing security headers
  (exists(ExpressApp app, CriticalSecurityHeader header |
     not hasSecurityHeader(app, header) and
     not hasSecurityHeader(app, "helmet-all") and // Helmet includes all
     vuln = app and
     message = "Missing security header: " + header.getDescription()
   )) or
  // Insecure CORS
  (exists(InsecureCORS cors |
     vuln = cors and
     message = cors.getIssue()
   ))
select vuln, message
