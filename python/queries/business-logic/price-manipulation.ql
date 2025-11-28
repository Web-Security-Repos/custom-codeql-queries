/**
 * @name Price Manipulation in Python
 * @description Detects price manipulation vulnerabilities
 * @kind path-problem
 * @problem.severity critical
 * @security-severity 8.5
 * @precision high
 * @id py/price-manipulation
 * @tags security
 *       business-logic
 *       price-manipulation
 */

import python
import semmle.python.security.dataflow.RemoteFlowSources
import DataFlow::PathGraph

/**
 * Price manipulation taint tracking
 */
class PriceManipulationConfig extends TaintTracking::Configuration {
  PriceManipulationConfig() { this = "PriceManipulationConfig" }
  
  override predicate isSource(DataFlow::Node source) {
    // User-controlled price values
    exists(AttributeAccess access |
      access.getObject().(Name).getId() = "request" and
      source.asExpr() = access
    ) and
    exists(string attr |
      source.asExpr().(AttributeAccess).getName() = attr and
      attr.toLowerCase().matches(["%price%", "%amount%", "%cost%", 
                                  "%total%", "%discount%", "%rate%"])
    )
  }
  
  override predicate isSink(DataFlow::Node sink) {
    // Payment processing
    exists(CallNode call |
      call.getFunc().(Name).getId() in ["charge", "process_payment", "create_payment"] and
      sink = call.getArg(_)
    ) or
    // Database operations
    exists(MethodCallNode call |
      call.getMethodName() in ["save", "create", "update"] and
      sink = call.getArg(_)
    ) or
    // Arithmetic operations
    exists(BinaryExpr expr |
      expr.getOp() instanceof Operator.Arithmetic and
      sink.asExpr() = expr.getAnOperand()
    )
  }
  
  override predicate isSanitizer(DataFlow::Node node) {
    // Type conversion with validation
    exists(CallNode call |
      call.getFunc().(Name).getId() in ["float", "int", "Decimal"] and
      node = call.getArg(0)
    ) or
    // Range validation
    exists(Compare comp |
      comp.getAnOperand() = node.asExpr() and
      comp.getOp() instanceof Operator.Comparison
    )
  }
}

/**
 * Negative price checks
 */
predicate hasNegativeCheck(DataFlow::Node value) {
  exists(If ifStmt, Compare comp |
    comp = ifStmt.getTest() and
    comp.getOp() instanceof Lt and
    comp.getLeft() = value.asExpr() and
    comp.getRight().(NumberLiteral).getValue() = "0"
  )
}

/**
 * Price from user-controlled source
 */
class UserControlledPrice extends Assignment {
  UserControlledPrice() {
    exists(Name var |
      var = this.getTarget() and
      var.getId().toLowerCase().matches("%price%")
    ) and
    exists(AttributeAccess access |
      access = this.getValue() and
      access.getObject().(AttributeAccess).getObject().(Name).getId() = "request"
    )
  }
}

from PriceManipulationConfig cfg, DataFlow::PathNode source, DataFlow::PathNode sink
where
  cfg.hasFlowPath(source, sink) and
  not hasNegativeCheck(source.getNode())
select sink.getNode(), source, sink,
  "User-controlled price flows to sensitive operation from $@",
  source.getNode(), "this input"
