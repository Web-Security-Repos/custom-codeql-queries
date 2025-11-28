/**
 * @name Missing CSRF Protection in Express Application
 * @description Detects Express applications that don't use CSRF protection middleware
 * @kind problem
 * @problem.severity warning
 * @security-severity 6.5
 * @precision medium
 * @id js/express-missing-csrf-protection
 * @tags security
 *       external/cwe/cwe-352
 *       express
 *       csrf
 */

import javascript

/**
 * Identifies Express app instances
 */
class ExpressApp extends DataFlow::SourceNode {
  ExpressApp() {
    this = DataFlow::moduleImport("express").getACall()
  }
}

/**
 * Identifies CSRF middleware usage
 */
class CSRFMiddleware extends DataFlow::CallNode {
  CSRFMiddleware() {
    // csurf middleware
    exists(DataFlow::ModuleImportNode csurf |
      csurf.getPath() = "csurf" and
      this = csurf.getACall()
    ) or
    // csrf middleware
    exists(DataFlow::ModuleImportNode csrf |
      csrf.getPath() = "csrf" and
      this = csrf.getACall()
    ) or
    // express-csrf
    exists(DataFlow::ModuleImportNode expressCSRF |
      expressCSRF.getPath() = "express-csrf" and
      this = expressCSRF.getACall()
    )
  }
}

/**
 * Identifies state-changing routes (POST, PUT, DELETE, PATCH)
 */
class StateChangingRoute extends DataFlow::MethodCallNode {
  ExpressApp app;
  
  StateChangingRoute() {
    app.getAMemberCall(["post", "put", "delete", "patch"]) = this
  }
  
  ExpressApp getApp() { result = app }
}

/**
 * Check if app uses CSRF protection
 */
predicate usesCSRFProtection(ExpressApp app) {
  exists(CSRFMiddleware csrf |
    app.getAMemberCall("use").getArgument(0) = csrf
  )
}

from ExpressApp app, StateChangingRoute route
where
  route.getApp() = app and
  not usesCSRFProtection(app) and
  // Exclude test files
  not route.getFile().getAbsolutePath().matches("%test%") and
  not route.getFile().getAbsolutePath().matches("%spec%")
select route, "Express route accepts state-changing requests without CSRF protection"
