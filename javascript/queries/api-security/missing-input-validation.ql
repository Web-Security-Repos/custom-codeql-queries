/**
 * @name Missing Input Validation in API
 * @description Detects API endpoints that directly use request data without validation
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 7.0
 * @precision medium
 * @id js/api-missing-input-validation
 * @tags security
 *       external/cwe/cwe-20
 *       api
 *       validation
 */

import javascript
import semmle.javascript.security.dataflow.RemoteFlowSources
import DataFlow::PathGraph

/**
 * Configuration for tracking unvalidated input
 */
class UnvalidatedInputConfig extends TaintTracking::Configuration {
  UnvalidatedInputConfig() { this = "UnvalidatedInputConfig" }
  
  override predicate isSource(DataFlow::Node source) {
    // Request parameters
    exists(DataFlow::PropRead read |
      read.getBase().asExpr().(VarAccess).getName() = "req" and
      read.getPropertyName() in ["body", "query", "params"] and
      source = read.getAPropertyRead()
    )
  }
  
  override predicate isSink(DataFlow::Node sink) {
    // Database operations
    exists(DataFlow::MethodCallNode call |
      call.getMethodName() in ["save", "create", "update", "insert", "findOneAndUpdate",
                               "updateOne", "updateMany", "insertOne", "insertMany"] and
      sink = call.getArgument(_)
    ) or
    // Direct response
    exists(DataFlow::MethodCallNode call |
      call.getMethodName() in ["send", "json", "write"] and
      call.getReceiver().asExpr().(VarAccess).getName() = "res" and
      sink = call.getArgument(0)
    ) or
    // File system operations
    exists(DataFlow::CallNode call |
      call = DataFlow::moduleMember("fs", _).getACall() and
      sink = call.getArgument(_)
    )
  }
  
  override predicate isSanitizer(DataFlow::Node node) {
    // Validation libraries
    exists(DataFlow::CallNode call |
      call = DataFlow::moduleImport(["joi", "yup", "express-validator", 
                                     "ajv", "validator"]).getACall() and
      node = call.getArgument(0)
    ) or
    // Type checking
    exists(DataFlow::CallNode call |
      call.getCalleeName() in ["parseInt", "parseFloat", "Number", "Boolean", 
                               "toString", "String"] and
      node = call.getArgument(0)
    ) or
    // Manual validation checks
    exists(ConditionNode cond |
      exists(DataFlow::Node test |
        test.asExpr() = cond.getTest() and
        test.asExpr().(CallExpr).getCalleeName() in ["test", "match", "includes", 
                                                      "startsWith", "endsWith"]
      ) and
      node.asExpr() = cond.getTest()
    )
  }
}

/**
 * Identifies validation middleware
 */
class ValidationMiddleware extends DataFlow::CallNode {
  ValidationMiddleware() {
    this.getCalleeName() in ["validate", "validateRequest", "validateBody", 
                             "checkSchema", "validationResult", "check", "body", 
                             "query", "param"]
  }
}

/**
 * Check if route has validation
 */
predicate hasValidation(DataFlow::MethodCallNode route) {
  exists(ValidationMiddleware vm |
    route.getArgument(_) = vm
  )
}

from UnvalidatedInputConfig cfg, DataFlow::PathNode source, DataFlow::PathNode sink,
     DataFlow::MethodCallNode route
where
  cfg.hasFlowPath(source, sink) and
  source.getNode().getContainer() = route.getCallback(_) and
  not hasValidation(route)
select sink.getNode(), source, sink,
  "API endpoint uses unvalidated input from $@", source.getNode(), "request data"
