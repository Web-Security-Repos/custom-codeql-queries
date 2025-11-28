/**
 * @name Missing Authentication Check Before Sensitive Operations
 * @description Detects functions that perform sensitive operations without verifying user authentication
 * @kind problem
 * @problem.severity error
 * @security-severity 9.0
 * @precision high
 * @id js/missing-authentication-check
 * @tags security
 *       external/cwe/cwe-306
 *       authentication
 *       authorization
 */

import javascript

/**
 * Sensitive operation patterns
 */
class SensitiveOperation extends DataFlow::CallNode {
  string operationType;
  
  SensitiveOperation() {
    // Database modifications
    (this.getMethodName() in ["save", "update", "delete", "remove", "destroy", 
                              "create", "insert", "modify", "drop"] and
     operationType = "database") or
    // File system operations
    (this = DataFlow::moduleMember("fs", _).getACall() and
     this.getCalleeName() in ["writeFile", "writeFileSync", "unlink", 
                              "unlinkSync", "rmdir", "rename"] and
     operationType = "filesystem") or
    // Payment operations
    (this.getMethodName() in ["charge", "refund", "transfer", "processPayment",
                              "createPayment", "capturePayment"] and
     operationType = "payment") or
    // User management
    (this.getMethodName() in ["createUser", "deleteUser", "updateUser", 
                              "resetPassword", "changeRole", "grantAccess"] and
     operationType = "user-management") or
    // Admin operations
    (this.getCalleeName().toLowerCase().matches("%admin%") and
     operationType = "admin") or
    // Email sending
    (this.getMethodName() in ["sendMail", "send", "sendEmail"] and
     operationType = "email")
  }
  
  string getOperationType() { result = operationType }
  
  DataFlow::FunctionNode getEnclosingFunction() {
    result = this.getContainer()
  }
}

/**
 * Authentication checks
 */
class AuthenticationCheck extends DataFlow::Node {
  AuthenticationCheck() {
    // Check for user/session verification
    exists(DataFlow::PropRead read |
      read = this and
      read.getPropertyName() in ["user", "userId", "session", "isAuthenticated", 
                                 "currentUser", "auth"] and
      read.getBase().asExpr().(VarAccess).getName() in ["req", "request", "context"]
    ) or
    // Check for token verification
    exists(DataFlow::CallNode call |
      call = this and
      call.getCalleeName() in ["verify", "verifyToken", "authenticate", 
                              "isAuthenticated", "requireAuth", "checkAuth"]
    ) or
    // Check for authorization header
    exists(DataFlow::PropRead read |
      read = this and
      read.getPropertyName() = "authorization" and
      read.getBase().getPropertyName() = "headers"
    ) or
    // Conditional check on auth status
    exists(IfStmt ifStmt |
      exists(DataFlow::Node cond |
        cond.asExpr() = ifStmt.getCondition() and
        cond.asExpr().toString().matches("%authenticated%") and
        this = cond
      )
    )
  }
}

/**
 * Route handlers and functions
 */
class RouteHandler extends DataFlow::FunctionNode {
  RouteHandler() {
    // Express route handlers
    exists(DataFlow::MethodCallNode route |
      route.getMethodName() in ["get", "post", "put", "delete", "patch", "all", "use"] and
      this = route.getCallback(_)
    ) or
    // Standalone async functions that might be handlers
    this.getFunction() instanceof ArrowFunctionExpr or
    this.getFunction() instanceof FunctionExpr
  }
  
  predicate hasAuthenticationCheck() {
    exists(AuthenticationCheck check |
      check.getContainer() = this
    ) or
    // Has auth middleware
    exists(DataFlow::MethodCallNode route |
      route.getCallback(_) = this and
      exists(DataFlow::CallNode middleware |
        middleware.getCalleeName() in ["authenticate", "requireAuth", 
                                       "isAuthenticated", "protect"] and
        route.getArgument(_) = middleware
      )
    )
  }
  
  predicate hasSensitiveOperation() {
    exists(SensitiveOperation op |
      op.getEnclosingFunction() = this
    )
  }
}

/**
 * Check for early returns on auth failure
 */
predicate hasEarlyReturn(DataFlow::FunctionNode func) {
  exists(IfStmt ifStmt, ReturnStmt ret |
    ifStmt.getContainer*() = func.getFunction() and
    ret.getContainer*() = ifStmt and
    exists(UnaryExpr notExpr |
      notExpr = ifStmt.getCondition() and
      notExpr.getOperator() = "!" and
      notExpr.getOperand().toString().matches("%user%")
    )
  )
}

from RouteHandler handler, SensitiveOperation op
where
  handler.hasSensitiveOperation() and
  not handler.hasAuthenticationCheck() and
  not hasEarlyReturn(handler) and
  op.getEnclosingFunction() = handler and
  // Exclude test files
  not handler.getFile().getAbsolutePath().matches("%test%") and
  not handler.getFile().getAbsolutePath().matches("%spec%")
select op,
  "Sensitive " + op.getOperationType() + " operation performed without authentication check"
