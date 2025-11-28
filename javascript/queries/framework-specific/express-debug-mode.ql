/**
 * @name Express Debug Mode Enabled
 * @description Detects Express applications running with debug mode or verbose error handling in production
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @precision high
 * @id js/express-debug-mode
 * @tags security
 *       external/cwe/cwe-209
 *       express
 *       information-disclosure
 */

import javascript

/**
 * Detects debug mode settings
 */
class DebugModeEnabled extends DataFlow::Node {
  DebugModeEnabled() {
    // app.set('env', 'development')
    exists(DataFlow::MethodCallNode setCall |
      setCall.getMethodName() = "set" and
      setCall.getArgument(0).getStringValue() = "env" and
      setCall.getArgument(1).getStringValue() = "development"
    ) and this = setCall
    or
    // process.env.NODE_ENV = 'development'
    exists(DataFlow::PropWrite write |
      write.getPropertyName() = "NODE_ENV" and
      write.getRhs().getStringValue() = "development"
    ) and this = write.getRhs()
    or
    // app.use(errorHandler()) with development option
    exists(DataFlow::CallNode errorHandler |
      errorHandler = DataFlow::moduleImport("errorhandler").getACall() and
      this = errorHandler
    )
  }
}

/**
 * Detects stack trace exposure in error handlers
 */
class StackTraceExposure extends DataFlow::MethodCallNode {
  StackTraceExposure() {
    exists(DataFlow::FunctionNode errorHandler |
      errorHandler.getNumParameter() = 4 and // Express error handler signature
      this.getMethodName() = ["send", "json", "render"] and
      this.getArgument(0).asExpr() instanceof PropAccess and
      this.getArgument(0).asExpr().(PropAccess).getPropertyName() = "stack"
    )
  }
}

from DataFlow::Node issue, string message
where
  (issue instanceof DebugModeEnabled and
   message = "Express application has debug mode enabled which may leak sensitive information") or
  (issue instanceof StackTraceExposure and
   message = "Express error handler exposes stack traces which may leak sensitive information")
select issue, message
