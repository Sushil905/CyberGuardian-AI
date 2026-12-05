import React from 'react';

interface SkeletonProps {
  className?: string;
}

export const Skeleton: React.FC<SkeletonProps> = ({ className }) => {
  return (
    <div
      className={`bg-slate-200 dark:bg-slate-800 animate-shimmer bg-gradient-to-r from-transparent via-slate-100 dark:via-slate-700 to-transparent bg-[length:200%_100%] ${className}`}
    />
  );
};
