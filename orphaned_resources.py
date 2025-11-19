#!/usr/bin/env python3
"""
Orphaned Resources Cost Optimization Module
Identifies and calculates cost savings for unused AWS resources
"""

import boto3
import json
from datetime import datetime, timedelta
from typing import Dict, List, Any

class OrphanedResourcesAnalyzer:
    def __init__(self, session=None):
        self.session = session or boto3.Session()
        
    def analyze_account(self, region: str) -> Dict[str, Any]:
        """Analyze orphaned resources in a specific region"""
        results = {
            'region': region,
            'timestamp': datetime.utcnow().isoformat(),
            'orphaned_resources': {},
            'total_monthly_savings': 0.0
        }
        
        # Initialize clients
        ec2 = self.session.client('ec2', region_name=region)
        logs = self.session.client('logs', region_name=region)
        rds = self.session.client('rds', region_name=region)
        elb = self.session.client('elbv2', region_name=region)
        
        # Analyze each resource type
        results['orphaned_resources']['ebs_volumes'] = self._check_unattached_ebs(ec2)
        results['orphaned_resources']['elastic_ips'] = self._check_unassociated_eips(ec2)
        results['orphaned_resources']['security_groups'] = self._check_unused_security_groups(ec2)
        results['orphaned_resources']['log_groups'] = self._check_large_log_groups(logs)
        results['orphaned_resources']['load_balancers'] = self._check_unused_load_balancers(elb, ec2)
        results['orphaned_resources']['rds_snapshots'] = self._check_old_rds_snapshots(rds)
        results['orphaned_resources']['nat_gateways'] = self._check_unused_nat_gateways(ec2)
        
        # Calculate total savings
        for resource_type, data in results['orphaned_resources'].items():
            results['total_monthly_savings'] += data.get('monthly_savings', 0)
            
        return results
    
    def _check_unattached_ebs(self, ec2) -> Dict[str, Any]:
        """Find unattached EBS volumes"""
        try:
            volumes = ec2.describe_volumes(Filters=[{'Name': 'status', 'Values': ['available']}])
            unattached = []
            monthly_savings = 0.0
            
            for vol in volumes['Volumes']:
                size_gb = vol['Size']
                vol_type = vol['VolumeType']
                # Rough pricing: gp3=$0.08/GB, gp2=$0.10/GB, io1=$0.125/GB
                cost_per_gb = {'gp3': 0.08, 'gp2': 0.10, 'io1': 0.125, 'io2': 0.125}.get(vol_type, 0.10)
                monthly_cost = size_gb * cost_per_gb
                monthly_savings += monthly_cost
                
                unattached.append({
                    'volume_id': vol['VolumeId'],
                    'size_gb': size_gb,
                    'type': vol_type,
                    'monthly_cost': round(monthly_cost, 2),
                    'created': vol['CreateTime'].isoformat()
                })
            
            return {
                'count': len(unattached),
                'volumes': unattached,
                'monthly_savings': round(monthly_savings, 2),
                'recommendation': 'Delete unused volumes or create snapshots if data needed'
            }
        except Exception as e:
            return {'error': str(e), 'count': 0, 'monthly_savings': 0}
    
    def _check_unassociated_eips(self, ec2) -> Dict[str, Any]:
        """Find unassociated Elastic IPs"""
        try:
            eips = ec2.describe_addresses()
            unassociated = []
            
            for eip in eips['Addresses']:
                if 'InstanceId' not in eip and 'NetworkInterfaceId' not in eip:
                    unassociated.append({
                        'allocation_id': eip['AllocationId'],
                        'public_ip': eip['PublicIp'],
                        'monthly_cost': 3.65  # $0.005/hour
                    })
            
            monthly_savings = len(unassociated) * 3.65
            
            return {
                'count': len(unassociated),
                'eips': unassociated,
                'monthly_savings': round(monthly_savings, 2),
                'recommendation': 'Release unassociated Elastic IPs'
            }
        except Exception as e:
            return {'error': str(e), 'count': 0, 'monthly_savings': 0}
    
    def _check_unused_security_groups(self, ec2) -> Dict[str, Any]:
        """Find unused security groups"""
        try:
            sgs = ec2.describe_security_groups()
            instances = ec2.describe_instances()
            enis = ec2.describe_network_interfaces()
            
            # Get all SGs in use
            used_sgs = set()
            for reservation in instances['Reservations']:
                for instance in reservation['Instances']:
                    for sg in instance.get('SecurityGroups', []):
                        used_sgs.add(sg['GroupId'])
            
            for eni in enis['NetworkInterfaces']:
                for sg in eni.get('Groups', []):
                    used_sgs.add(sg['GroupId'])
            
            unused = []
            for sg in sgs['SecurityGroups']:
                if sg['GroupName'] != 'default' and sg['GroupId'] not in used_sgs:
                    unused.append({
                        'group_id': sg['GroupId'],
                        'group_name': sg['GroupName'],
                        'description': sg['Description']
                    })
            
            return {
                'count': len(unused),
                'security_groups': unused,
                'monthly_savings': 0,  # No direct cost but reduces complexity
                'recommendation': 'Delete unused security groups to reduce attack surface'
            }
        except Exception as e:
            return {'error': str(e), 'count': 0, 'monthly_savings': 0}
    
    def _check_large_log_groups(self, logs) -> Dict[str, Any]:
        """Find large CloudWatch log groups"""
        try:
            log_groups = logs.describe_log_groups()
            large_groups = []
            monthly_savings = 0.0
            
            for lg in log_groups['logGroups']:
                stored_bytes = lg.get('storedBytes', 0)
                if stored_bytes > 1024 * 1024 * 1024:  # > 1GB
                    stored_gb = stored_bytes / (1024 * 1024 * 1024)
                    monthly_cost = stored_gb * 0.50  # $0.50/GB/month
                    monthly_savings += monthly_cost * 0.7  # Assume 70% can be optimized
                    
                    large_groups.append({
                        'log_group': lg['logGroupName'],
                        'size_gb': round(stored_gb, 2),
                        'monthly_cost': round(monthly_cost, 2),
                        'retention_days': lg.get('retentionInDays', 'Never')
                    })
            
            return {
                'count': len(large_groups),
                'log_groups': large_groups,
                'monthly_savings': round(monthly_savings, 2),
                'recommendation': 'Set retention policies and export old logs to S3'
            }
        except Exception as e:
            return {'error': str(e), 'count': 0, 'monthly_savings': 0}
    
    def _check_unused_load_balancers(self, elb, ec2) -> Dict[str, Any]:
        """Find load balancers with no healthy targets"""
        try:
            lbs = elb.describe_load_balancers()
            unused = []
            monthly_savings = 0.0
            
            for lb in lbs['LoadBalancers']:
                tgs = elb.describe_target_groups(LoadBalancerArn=lb['LoadBalancerArn'])
                has_healthy_targets = False
                
                for tg in tgs['TargetGroups']:
                    health = elb.describe_target_health(TargetGroupArn=tg['TargetGroupArn'])
                    if any(t['TargetHealth']['State'] == 'healthy' for t in health['TargetHealthDescriptions']):
                        has_healthy_targets = True
                        break
                
                if not has_healthy_targets:
                    # ALB: ~$16/month, NLB: ~$16/month
                    lb_cost = 16.0
                    monthly_savings += lb_cost
                    
                    unused.append({
                        'name': lb['LoadBalancerName'],
                        'arn': lb['LoadBalancerArn'],
                        'type': lb['Type'],
                        'monthly_cost': lb_cost
                    })
            
            return {
                'count': len(unused),
                'load_balancers': unused,
                'monthly_savings': round(monthly_savings, 2),
                'recommendation': 'Delete load balancers with no healthy targets'
            }
        except Exception as e:
            return {'error': str(e), 'count': 0, 'monthly_savings': 0}
    
    def _check_old_rds_snapshots(self, rds) -> Dict[str, Any]:
        """Find old RDS snapshots"""
        try:
            snapshots = rds.describe_db_snapshots(SnapshotType='manual')
            old_snapshots = []
            monthly_savings = 0.0
            cutoff_date = datetime.utcnow() - timedelta(days=90)
            
            for snap in snapshots['DBSnapshots']:
                if snap['SnapshotCreateTime'].replace(tzinfo=None) < cutoff_date:
                    size_gb = snap.get('AllocatedStorage', 0)
                    monthly_cost = size_gb * 0.095  # $0.095/GB/month
                    monthly_savings += monthly_cost
                    
                    old_snapshots.append({
                        'snapshot_id': snap['DBSnapshotIdentifier'],
                        'db_instance': snap['DBInstanceIdentifier'],
                        'size_gb': size_gb,
                        'created': snap['SnapshotCreateTime'].isoformat(),
                        'monthly_cost': round(monthly_cost, 2)
                    })
            
            return {
                'count': len(old_snapshots),
                'snapshots': old_snapshots,
                'monthly_savings': round(monthly_savings, 2),
                'recommendation': 'Delete snapshots older than 90 days if not needed'
            }
        except Exception as e:
            return {'error': str(e), 'count': 0, 'monthly_savings': 0}
    
    def _check_unused_nat_gateways(self, ec2) -> Dict[str, Any]:
        """Find NAT gateways with no traffic"""
        try:
            nat_gws = ec2.describe_nat_gateways()
            route_tables = ec2.describe_route_tables()
            
            # Get NAT gateways referenced in route tables
            used_nats = set()
            for rt in route_tables['RouteTables']:
                for route in rt.get('Routes', []):
                    if route.get('NatGatewayId'):
                        used_nats.add(route['NatGatewayId'])
            
            unused = []
            monthly_savings = 0.0
            
            for nat in nat_gws['NatGateways']:
                if nat['State'] == 'available' and nat['NatGatewayId'] not in used_nats:
                    monthly_cost = 32.85  # $0.045/hour
                    monthly_savings += monthly_cost
                    
                    unused.append({
                        'nat_gateway_id': nat['NatGatewayId'],
                        'subnet_id': nat['SubnetId'],
                        'monthly_cost': monthly_cost
                    })
            
            return {
                'count': len(unused),
                'nat_gateways': unused,
                'monthly_savings': round(monthly_savings, 2),
                'recommendation': 'Delete NAT gateways not referenced in route tables'
            }
        except Exception as e:
            return {'error': str(e), 'count': 0, 'monthly_savings': 0}

def main():
    """Test the orphaned resources analyzer"""
    analyzer = OrphanedResourcesAnalyzer()
    results = analyzer.analyze_account('us-east-1')
    print(json.dumps(results, indent=2, default=str))

if __name__ == '__main__':
    main()
