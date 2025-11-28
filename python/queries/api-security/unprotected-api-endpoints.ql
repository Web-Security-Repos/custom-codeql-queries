/**
 * @name Unprotected API Endpoints in Python
 * @description Detects Flask and FastAPI endpoints lacking authentication
 * @kind problem
 * @problem.severity error
 * @security-severity 8.0
 * @precision high
 * @id py/unprotected-api-endpoint
 * @tags security
 *       external/cwe/cwe-306
 *       api
 *       authentication
 */

import python
import semmle.python.frameworks.Flask
import semmle.python.frameworks.FastApi

/**
 * Flask or FastAPI route decorator
 */
class APIRouteDecorator extends Decorator {
  Function handler;
  string path;
  string method;
  
  APIRouteDecorator() {
    // Flask routes
    (exists(AttributeAccess access |
      access = this.getExpr() and
      access.getObject().(Name).getId() = "app" and
      access.getName() in ["route", "get", "post", "put", "delete", "patch"] and
      handler = this.getDecoratedFunction() and
      path = this.getArg(0).(StringLiteral).getValue() and
      method = access.getName()
    ) or
    // FastAPI routes
    exists(AttributeAccess access |
      access = this.getExpr() and
      access.getObject().(Name).getId() = ["app", "router"] and
      access.getName() in ["get", "post", "put", "delete", "patch", "api_route"] and
      handler = this.getDecoratedFunction() and
      path = this.getArg(0).(StringLiteral).getValue() and
      method = access.getName()
    ))
  }
  
  Function getHandler() { result = handler }
  string getPath() { result = path }
  string getMethod() { result = method }
  
  predicate isAPIPath() {
    path.matches("/api/%") or
    path.matches("/v1/%") or
    path.matches("/v2/%") or
    path.matches("/graphql%")
  }
  
  predicate isPublicPath() {
    path.matches("%/login%") or
    path.matches("%/register%") or
    path.matches("%/health%") or
    path.matches("%/docs%") or
    path.matches("%/public%")
  }
}

/**
 * Authentication decorator
 */
class AuthDecorator extends Decorator {
  AuthDecorator() {
    this.getName() in ["login_required", "jwt_required", "token_required",
                      "requires_auth", "authenticate", "authorized",
                      "protected", "require_token", "require_api_key"] or
    exists(AttributeAccess access |
      access = this.getExpr() and
      access.getName() in ["login_required", "jwt_required", "protected"]
    )
  }
}

/**
 * Check if handler has authentication
 */
predicate hasAuthentication(Function handler) {
  // Has auth decorator
  exists(AuthDecorator auth |
    auth.getDecoratedFunction() = handler
  ) or
  // Checks authentication in function body
  exists(Name name |
    name.getId() in ["current_user", "g.user", "request.user", "auth"] and
    name.getScope() = handler
  ) or
  // Checks authorization header
  exists(AttributeAccess access |
    access.getObject().(AttributeAccess).getName() = "headers" and
    access.getName() = "get" and
    access.getArg(0).(StringLiteral).getValue() = "Authorization" and
    access.getScope() = handler
  )
}

/**
 * Sensitive operations
 */
predicate isSensitiveOperation(APIRouteDecorator route) {
  route.getMethod() in ["post", "put", "delete", "patch"] or
  route.getPath().matches("%user%") or
  route.getPath().matches("%admin%") or
  route.getPath().matches("%account%") or
  route.getPath().matches("%payment%") or
  route.getPath().matches("%data%")
}

from APIRouteDecorator route
where
  route.isAPIPath() and
  not route.isPublicPath() and
  not hasAuthentication(route.getHandler()) and
  isSensitiveOperation(route) and
  not route.getLocation().getFile().getName().matches("%test%")
select route,
  "API endpoint '" + route.getPath() + "' (" + route.getMethod() + 
  ") lacks authentication/authorization checks"
