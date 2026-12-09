import { Navigate, useParams } from "react-router-dom";
import { DrillSession } from "../firewall/DrillSession";
import { PROTECTION } from "../protection/paths";

/** `/protection/drill/:id`: one firewall drill, live or replayed. Drills are started from Protection. */
export default function FirewallDrill() {
  const { id } = useParams();
  return id ? <DrillSession key={id} id={id} /> : <Navigate to={PROTECTION} replace />;
}
