/**
 * @name Unprotected API Endpoints
 * @description Detects API endpoints that lack authentication or authorization checks
 * @kind problem
 * @problem.severity error
 * @security-severity 8.0
 * @precision high
 * @id js/unprotected-api-endpoint
 * @tags security
 *       external/cwe/cwe-306
 *       api
 *       authentication
 */

import javascript

/**
 * Identifies API route definitions
 */
class APIRoute extends DataFlow::MethodCallNode {
  string method;
  DataFlow::Node routePath;
  DataFlow::FunctionNode handler;
  
  APIRoute() {
    exists(DataFlow::SourceNode app |
      app = DataFlow::moduleImport("express").getACall() and
      this = app.getAMemberCall(["get", "post", "put", "patch", "delete", "all"]) and
      method = this.getMethodName() and
      routePath = this.getArgument(0) and
      handler = this.getCallback(_)
    )
  }
  
  string getMethod() { result = method }
  DataFlow::Node getPath() { result = routePath }
  DataFlow::FunctionNode getHandler() { result = handler }
  
  predicate isAPIPath() {
    routePath.getStringValue().matches("/api/%") or
    routePath.getStringValue().matches("/v1/%") or
    routePath.getStringValue().matches("/v2/%") or
    routePath.getStringValue().matches("/graphql%")
  }
  
  predicate isPublicPath() {
    routePath.getStringValue().matches("%/login%") or
    routePath.getStringValue().matches("%/register%") or
    routePath.getStringValue().matches("%/signup%") or
    routePath.getStringValue().matches("%/health%") or
    routePath.getStringValue().matches("%/status%") or
    routePath.getStringValue().matches("%/public%")
  }
}

/**
 * Identifies authentication middleware
 */
class AuthenticationMiddleware extends DataFlow::Node {
  AuthenticationMiddleware() {
    // Common auth middleware patterns
    exists(DataFlow::CallNode call |
      call.getCalleeName() in ["authenticate", "requireAuth", "isAuthenticated", 
                               "verifyToken", "checkAuth", "ensureAuthenticated",
                               "passport.authenticate", "jwt", "auth"] and
      this = call
    ) or
    // Auth checks in handler
    exists(DataFlow::PropRead read |
      read.getPropertyName() in ["user", "userId", "isAuthenticated", "auth"] and
      read.getBase().asExpr().(VarAccess).getName() = "req" and
      this = read
    )
  }
}

/**
 * Check if route has authentication
 */
predicate hasAuthentication(APIRoute route) {
  // Check for auth middleware in route definition
  exists(AuthenticationMiddleware auth |
    route.getArgument(_) = auth
  ) or
  // Check for auth checks in handler function
  exists(AuthenticationMiddleware auth |
    auth.getContainer() = route.getHandler()
  ) or
  // Check for authorization header access
  exists(DataFlow::PropRead read |
    read.getContainer() = route.getHandler() and
    read.getPropertyName() = "authorization" and
    read.getBase().getPropertyName() = "headers"
  )
}

/**
 * Identifies sensitive operations
 */
predicate isSensitiveOperation(APIRoute route) {
  // State-changing methods
  route.getMethod() in ["post", "put", "patch", "delete"] or
  // Paths suggesting sensitive data
  route.getPath().getStringValue().matches("%user%") or
  route.getPath().getStringValue().matches("%admin%") or
  route.getPath().getStringValue().matches("%account%") or
  route.getPath().getStringValue().matches("%payment%") or
  route.getPath().getStringValue().matches("%order%") or
  route.getPath().getStringValue().matches("%data%") or
  route.getPath().getStringValue().matches("%config%")
}

from APIRoute route
where
  route.isAPIPath() and
  not route.isPublicPath() and
  not hasAuthentication(route) and
  isSensitiveOperation(route) and
  not route.getFile().getAbsolutePath().matches("%test%")
select route, 
  "API endpoint '" + route.getPath().getStringValue() + 
  "' (" + route.getMethod().toUpperCase() + 
  ") appears to lack authentication/authorization checks"
