/** Private authority values never enter the development result JSON. */
export class Authority {
  constructor(owner,sdk,document,source,provenance,name){Object.assign(this,{owner,sdk,document,source,provenance,name});}
  async phase(name,action){try{return await action();}catch(error){error.workflow_stage=`authority-${this.name}-${name}`;throw error;}}
  request(){return {query:"",required:[this.document.id],allowed:[this.document.id],max_tokens:1024,max_blocks:1};}
  async grant(owner){return this.phase("grant",()=>owner.grant({id:`workflow-${this.name}`,allowed_sources:["small","corpus","notes"],writable_sources:["notes"],policy_revision:"synthetic-local-workflow"},{limits:{max_proposal_documents:8}}));}
  async reviews(owner,client,context){
    const submission=await client.submitAnswer(context.ticket,{snapshot_id:context.context.snapshot.id,claims:[{text:this.document.text,citations:[this.document.id],confidence_bps:9900}]});
    const review={authority_revision:"synthetic-local-review",reviews:(await this.phase("submission",()=>owner.submission(context.ticket))).review_keys.map(claim_key=>({claim_key,verdict:"supported"})),policy:{}};
    if((await this.phase("check-answer",()=>owner.checkAnswer(context.ticket,submission,review.reviews))).assessment.decision!=="release")throw new Error("PrivateAuthorityReviewRequired");
    return {submission,review};
  }
  async prepare(){
    this.revision=await this.owner.sourceRevision(this.source);this.epoch=(await this.owner.capabilities()).epoch;
    const connection=await this.grant(this.owner);this.privateConfig=connection.export();this.client=new this.sdk.LocalContextClient(connection,{timeoutMs:15000});
    this.context=await this.client.compile(this.request());Object.assign(this,await this.reviews(this.owner,this.client,this.context));
    this.binding=await this.phase("bind-execution",()=>this.owner.bindExecution(this.context.ticket,this.submission,"local-development-effect","1220"+"a".repeat(64),this.review));
    const proposed=await this.client.proposeSource(`pending-${this.name}`,"notes",await this.client.sourceRevision("notes"),[{id:`pending-${this.name}`,source:"notes",text:"UNADMITTED_SYNTHETIC_INPUT",start_line:1}]);
    if(proposed.outcome.status!=="pending"||(await this.phase("proposal",()=>this.owner.proposal(proposed.proposal_id))).documents.length!==1)throw new Error("PrivateAuthorityProposalRequired");
    this.proposal=proposed.proposal_id;this.transaction=await this.phase("begin-staging",()=>this.owner.beginSourceReplace(this.source,this.revision,this.provenance));
    if(await this.phase("append-staging",()=>this.owner.appendSourceDocuments(this.transaction,[{...this.document,source:this.source,id:`staged-${this.name}`,text:"UNCOMMITTED_SYNTHETIC_INPUT"}]))!==1||this.binding.epoch!==this.epoch)throw new Error("PrivateAuthorityStagingRequired");
    return this;
  }
  async check(owner){
    const revision=await owner.sourceRevision(this.source);if(revision.version!==this.revision.version||revision.epoch===this.revision.epoch)throw new Error("EqualVersionFreshAuthorityRequired");
    const stale=new this.sdk.LocalContextClient(this.sdk.LocalBrokerConnection.fromConfig({...this.privateConfig,port:(await owner.capabilities()).port}),{timeoutMs:5000});
    const fresh=new this.sdk.LocalContextClient(await this.grant(owner),{timeoutMs:15000});
    const result={old_revision:this.revision,revision,refusals:[],external_effect_executed:false};let primary=null;
    const refused=async(stage,code,action)=>{try{await action();}catch(error){if(!(error instanceof this.sdk.LocalBrokerError)||error.code!==code||(stage==="old-grant"&&error.dispatched!==false))throw new Error("RetiredAuthorityDisposition",{cause:error});result.refusals.push({stage,code:error.code,dispatched:error.dispatched});return;}throw new Error("RetiredAuthorityAccepted");};
    try{
      await refused("old-grant","Transport",()=>stale.compile(this.request()));
      await refused("old-ticket","AccessDenied",()=>fresh.revalidate(this.context.ticket));
      await refused("old-submission","AccessDenied",()=>owner.submission(this.context.ticket));
      await refused("old-review-ticket","AccessDenied",()=>owner.checkAnswer(this.context.ticket,this.submission,this.review.reviews));
      await refused("old-effect-binding","AccessDenied",()=>owner.takeExecutionHandoff(this.binding,this.review));
      await refused("old-agent-proposal","AccessDenied",()=>fresh.proposalStatus(`pending-${this.name}`));
      await refused("old-host-proposal","AccessDenied",()=>owner.proposal(this.proposal));
      await refused("old-staging","Stale",()=>owner.commitSourceReplace(this.transaction));
      await refused("old-source-revision","Conflict",()=>owner.replaceSource(this.source,this.revision,[],this.provenance));
      if(await owner.abortSourceReplace(this.transaction)!==false)throw new Error("RetiredStagingRevived");
      const context=await fresh.compile(this.request()),{submission,review}=await this.reviews(owner,fresh,context);
      await refused("old-review-keys","InvalidInput",()=>owner.checkAnswer(context.ticket,submission,this.review.reviews));
      const binding=await owner.bindExecution(context.ticket,submission,"local-fresh-effect","1220"+"b".repeat(64),review),handoff=await owner.takeExecutionHandoff(binding,review);
      if(JSON.stringify(handoff.binding)!==JSON.stringify(binding)||handoff.checked.assessment.decision!=="release")throw new Error("FreshLocalHandoffRequired");
      await refused("second-new-handoff","Conflict",()=>owner.takeExecutionHandoff(binding,review));await fresh.forgetTicket(context.ticket);
      return {...result,status:"verified-local-authority-retirement",fresh_review_release:true,fresh_handoff_consumed_once:true,old_staging_abort:false};
    }catch(error){primary=error;throw error;}finally{const failures=[];for(const client of [fresh,stale,this.client])try{await client.close();}catch(error){failures.push(error.constructor.name);}if(failures.length){result.client_cleanup_errors=failures;if(!primary)throw new Error("AuthorityClientCleanupIncomplete");}}
  }
}
