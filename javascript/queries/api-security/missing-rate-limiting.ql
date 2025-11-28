/**
 * @name Missing Rate Limiting on API Endpoints
 * @description Detects API endpoints without rate limiting that could be vulnerable to DoS or brute force attacks
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.5
 * @precision medium
 * @id js/api-missing-rate-limiting
 * @tags security
 *       external/cwe/cwe-307
 *       api
 *       rate-limiting
 *       dos
 */

import javascript

/**
 * Rate limiting middleware libraries
 */
class RateLimitingMiddleware extends DataFlow::Node {
  RateLimitingMiddleware() {
    exists(DataFlow::ModuleImportNode imp |
      imp.getPath() in ["express-rate-limit", "rate-limiter-flexible", 
                        "express-brute", "express-slow-down", "bottleneck",
                        "rate-limit-redis", "koa-ratelimit"] and
      this = imp.getACall()
    ) or
    exists(DataFlow::CallNode call |
      call.getCalleeName() in ["rateLimit", "rateLimiter", "throttle", 
                               "slowDown", "bruteforce"] and
      this = call
    )
  }
}

/**
 * Sensitive endpoints that need rate limiting
 */
class SensitiveAPIEndpoint extends DataFlow::MethodCallNode {
  string path;
  string method;
  
  SensitiveAPIEndpoint() {
    exists(DataFlow::SourceNode app |
      app = DataFlow::moduleImport("express").getACall() and
      this = app.getAMemberCall(["get", "post", "put", "patch", "delete"]) and
      method = this.getMethodName() and
      path = this.getArgument(0).getStringValue()
    ) and
    (
      // Authentication endpoints (brute force risk)
      path.matches("%/login%") or
      path.matches("%/auth%") or
      path.matches("%/signin%") or
      path.matches("%/token%") or
      // Password reset (abuse risk)
      path.matches("%/reset%") or
      path.matches("%/forgot%") or
      // Data endpoints (scraping risk)
      path.matches("%/search%") or
      path.matches("%/export%") or
      path.matches("%/download%") or
      // Resource intensive operations
      path.matches("%/generate%") or
      path.matches("%/process%") or
      path.matches("%/upload%") or
      // API endpoints
      path.matches("/api/%") or
      path.matches("/v1/%") or
      path.matches("/v2/%")
    )
  }
  
  string getPath() { result = path }
  string getMethod() { result = method }
}

/**
 * Check if app or route has rate limiting
 */
predicate hasRateLimiting(DataFlow::Node node) {
  exists(RateLimitingMiddleware rl |
    // Global rate limiting
    exists(DataFlow::MethodCallNode use |
      use.getMethodName() = "use" and
      use.getArgument(_) = rl
    ) or
    // Route-specific rate limiting
    node.(DataFlow::MethodCallNode).getArgument(_) = rl
  )
}

from SensitiveAPIEndpoint endpoint
where
  not hasRateLimiting(endpoint) and
  not endpoint.getFile().getAbsolutePath().matches("%test%")
select endpoint,
  "API endpoint '" + endpoint.getPath() + "' (" + endpoint.getMethod().toUpperCase() + 
  ") lacks rate limiting and may be vulnerable to abuse"
