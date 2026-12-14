//! Statistical finite-flight and SMC branch-request synthesis for the frontier planner.

use crate::CampaignCodecError;
use crate::planner_service::{
    BranchRequest, PlannerRequest, PlanningScanPosition, SmcRequestBasis, StatisticalRequestBasis,
};

pub(super) fn canonical_statistical_request(
    request: &PlannerRequest,
    invocation: crate::PlannerInvocationId,
) -> Result<Option<(PlanningScanPosition, BranchRequest)>, CampaignCodecError> {
    if let Some(basis) = request.statistical_request_basis() {
        return canonical_finite_statistical_request(request, invocation, basis).map(Some);
    }
    let Some(basis) = request.smc_request_basis() else {
        return Ok(None);
    };
    canonical_smc_request(request, invocation, basis).map(Some)
}

fn canonical_finite_statistical_request(
    request: &PlannerRequest,
    invocation: crate::PlannerInvocationId,
    basis: StatisticalRequestBasis,
) -> Result<(PlanningScanPosition, BranchRequest), CampaignCodecError> {
    let design =
        request
            .policy()
            .statistical_sampling_design()
            .ok_or(CampaignCodecError::InvalidValue {
                reason: "statistical planner basis has no sampling design",
            })?;
    let draw = design
        .draw(basis.coordinate())
        .ok_or(CampaignCodecError::InvalidValue {
            reason: "statistical planner basis coordinate is not planned",
        })?;
    let distribution =
        design
            .distributions()
            .get(&draw.model())
            .ok_or(CampaignCodecError::InvalidValue {
                reason: "statistical planner draw model is not planned",
            })?;
    let branch_point = crate::ChoiceOpportunity::branch_point_id_for_semantics(
        basis.configuration(),
        draw.opportunity_semantics(),
    );
    let source = crate::CandidateSource::statistical_finite(
        basis.coordinate(),
        draw.model(),
        distribution.target_masses().clone(),
        distribution.proposal_masses().clone(),
    )?;
    let branch_request = BranchRequest::new(
        BranchRequest::identity(
            branch_point,
            basis.parent(),
            draw.opportunity(),
            draw.domain(),
        ),
        source,
        crate::BranchRequestCause::Planner(invocation),
        crate::BranchBudget::new(1, 1)?,
        request.policy().bound_stop(draw.stop().clone())?,
    )?;
    let selected = PlanningScanPosition::new(branch_point, branch_request.id()?);
    Ok((selected, branch_request))
}

fn canonical_smc_request(
    request: &PlannerRequest,
    invocation: crate::PlannerInvocationId,
    basis: &SmcRequestBasis,
) -> Result<(PlanningScanPosition, BranchRequest), CampaignCodecError> {
    let design = request.policy().sequential_monte_carlo_design().ok_or(
        CampaignCodecError::InvalidValue {
            reason: "SMC planner basis has no SMC design",
        },
    )?;
    let particle = basis.particle();
    let stage = design
        .stage(particle.generation())
        .ok_or(CampaignCodecError::InvalidValue {
            reason: "SMC planner basis stage is not planned",
        })?;
    let selector = stage.selector();
    let opportunity = basis.opportunity();
    let domain = basis.domain();
    let distribution =
        design
            .distributions()
            .get(&selector.model())
            .ok_or(CampaignCodecError::InvalidValue {
                reason: "SMC planner basis model is not planned",
            })?;
    if particle.slot() >= design.particle_count()
        || opportunity.declaration_semantics() != selector.declaration()
        || opportunity.domain_semantics() != selector.domain()
        || opportunity.instance() != selector.instance()
        || opportunity.model_prior() != Some(selector.model())
        || opportunity.domain() != domain.id()?
        || domain.cardinality() != distribution.target_masses().len() as u128
        || distribution
            .target_masses()
            .keys()
            .any(|value| !domain.contains(value))
    {
        return Err(CampaignCodecError::InvalidValue {
            reason: "SMC planner basis disagrees with its selector or support",
        });
    }
    let branch_point = opportunity.branch_point_id(basis.configuration());
    let source = crate::CandidateSource::statistical_smc(
        basis.generation(),
        particle.id(),
        particle.generation(),
        particle.slot(),
        selector.model(),
        distribution.target_masses().clone(),
        distribution.proposal_masses().clone(),
    )?;
    let branch_request = BranchRequest::new(
        BranchRequest::identity(
            branch_point,
            basis.parent(),
            opportunity.id()?,
            domain.id()?,
        ),
        source,
        crate::BranchRequestCause::Planner(invocation),
        crate::BranchBudget::new(1, 1)?,
        request.policy().bound_stop(selector.stop().clone())?,
    )?;
    let selected = PlanningScanPosition::new(branch_point, branch_request.id()?);
    Ok((selected, branch_request))
}
