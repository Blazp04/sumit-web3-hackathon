import { Navigate, useParams } from "react-router-dom";
import { GuardStory } from "../protection/GuardStory";
import { PROTECTION } from "../protection/paths";
import { ProtectionShell } from "../protection/Shell";

/** `/protection/guard/:address`: one guarded contract of the attached deployment, laid out like a monitoring session. */
export default function GuardedContract() {
  const { address } = useParams();
  if (!address) return <Navigate to={PROTECTION} replace />;
  return (
    <ProtectionShell>
      <GuardStory key={address} address={address.toLowerCase()} />
    </ProtectionShell>
  );
}
