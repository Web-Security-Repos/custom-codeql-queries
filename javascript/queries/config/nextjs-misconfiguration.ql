/**
 * @name Next.js Security Misconfiguration
 * @description Detects security misconfigurations in Next.js applications
 * @kind problem
 * @problem.severity warning
 * @security-severity 6.0
 * @precision high
 * @id js/nextjs-misconfiguration
 * @tags security
 *       configuration
 *       nextjs
 *       react
 */

import javascript

/**
 * Next.js configuration file
 */
class NextConfig extends DataFlow::ObjectLiteralNode {
  NextConfig() {
    exists(Module m |
      m.getName().matches("%next.config%") and
      this = m.getAnExportedValue("default")
    ) or
    exists(DataFlow::PropWrite export |
      export.getPropertyName() = "exports" and
      export.getBase().asExpr().(VarAccess).getName() = "module" and
      this = export.getRhs()
    )
  }
}

/**
 * Insecure Next.js settings
 */
class InsecureNextSetting extends DataFlow::PropWrite {
  string issue;
  
  InsecureNextSetting() {
    exists(NextConfig config |
      this = config.getAPropertyWrite() and
      (
        // React strict mode disabled
        (this.getPropertyName() = "reactStrictMode" and
         this.getRhs().getBooleanValue() = false and
         issue = "React strict mode disabled") or
        // Compression disabled (security through obscurity)
        (this.getPropertyName() = "compress" and
         this.getRhs().getBooleanValue() = false and
         issue = "Compression disabled") or
        // PoweredByHeader enabled
        (this.getPropertyName() = "poweredByHeader" and
         this.getRhs().getBooleanValue() = true and
         issue = "X-Powered-By header enabled (information disclosure)") or
        // Unsafe external image sources
        (this.getPropertyName() = "images" and
         exists(DataFlow::ObjectLiteralNode images |
           images = this.getRhs() and
           images.hasPropertyWrite("domains", any(DataFlow::ArrayLiteralNode arr |
             arr.getAnElement().getStringValue() = "*"
           )) and
           issue = "Wildcard domain for image sources"
         ))
      )
    )
  }
  
  string getIssue() { result = issue }
}

/**
 * Missing security headers in Next.js
 */
class MissingNextSecurityHeaders extends NextConfig {
  MissingNextSecurityHeaders() {
    not exists(DataFlow::FunctionNode headers |
      this.hasPropertyWrite("headers", headers) or
      exists(DataFlow::ArrayLiteralNode headerArray |
        headers.getAReturn() = headerArray and
        exists(DataFlow::ObjectLiteralNode header |
          header = headerArray.getAnElement() and
          header.hasPropertyWrite("key", any(DataFlow::Node n |
            n.getStringValue() in ["Content-Security-Policy", "X-Frame-Options",
                                   "X-Content-Type-Options", "Strict-Transport-Security"]
          ))
        )
      )
    )
  }
}

/**
 * Dangerous rewrites/redirects
 */
class DangerousRewrite extends DataFlow::ObjectLiteralNode {
  string issue;
  
  DangerousRewrite() {
    exists(DataFlow::ArrayLiteralNode rewrites, NextConfig config |
      config.hasPropertyWrite(["rewrites", "redirects"], rewrites) and
      this = rewrites.getAnElement() and
      (
        // Open redirect pattern
        (this.hasPropertyWrite("destination", any(DataFlow::Node n |
           n.getStringValue().matches("%:path*%") or
           n.getStringValue().matches("%(.*)%")
         )) and
         issue = "Potential open redirect in rewrite/redirect rule") or
        // Permanent redirect without validation
        (this.hasPropertyWrite("permanent", any(DataFlow::Node n |
           n.getBooleanValue() = true
         )) and
         not this.hasPropertyWrite("source", any(DataFlow::Node n |
           n.getStringValue().matches("^/%")
         )) and
         issue = "Permanent redirect without proper validation")
      )
    )
  }
  
  string getIssue() { result = issue }
}

from DataFlow::Node vuln, string message
where
  (exists(InsecureNextSetting setting |
     vuln = setting and
     message = "Next.js misconfiguration: " + setting.getIssue()
   )) or
  (vuln instanceof MissingNextSecurityHeaders and
   message = "Next.js configuration missing security headers") or
  (exists(DangerousRewrite rewrite |
     vuln = rewrite and
     message = "Next.js " + rewrite.getIssue()
   ))
select vuln, message
